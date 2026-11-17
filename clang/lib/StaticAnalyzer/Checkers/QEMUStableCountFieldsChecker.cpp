//===- QEMUStableCountFieldsChecker.cpp -------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// QEMU device structs carry realize/init-time element counts and QOM property
// fields (DEFINE_PROP_*) that no runtime callback mutates.  Without AST facts,
// an opaque call that receives the device pointer invalidates every field, so
// a guard such as "if (idx >= s->queues) return;" followed by
// "external(s); use(s->vqs[idx]);" loses the relation between idx and s->queues.
//
// V5 Part 2.2: Replaces the earlier field-name heuristic with AST facts:
// a scalar integer field is preserved across opaque call invalidation iff it is
// NEVER written in non-init/realize code in the translation unit (and not
// overwritten by non-equal VMState migration fields) AND at least one of:
//   1. It is declared in a QOM Property table (DEFINE_PROP_* initializer),
//   2. It is written in a realize / init / instance_init function, or
//   3. It sizes a heap or IRQ array allocation in an init/allocation helper.
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/Expr.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/Type.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugReporter.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/CheckerManager.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/AnalysisManager.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CallEvent.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/CheckerContext.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/ProgramStateTrait.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringRef.h"

using namespace clang;
using namespace ento;

REGISTER_MAP_WITH_PROGRAMSTATE(QEMUStableCountValues, const FieldRegion *, SVal)

namespace {

static const Expr *stripExpr(const Expr *E) {
  if (!E)
    return nullptr;
  E = E->IgnoreParenImpCasts();
  while (const auto *CE = dyn_cast<ConstantExpr>(E))
    E = CE->getSubExpr()->IgnoreParenImpCasts();
  return E->IgnoreParenCasts();
}

static bool isRecordNamed(const RecordDecl *RD, StringRef Name) {
  if (!RD)
    return false;
  if (RD->getName() == Name)
    return true;
  if (const TypedefNameDecl *TD = RD->getTypedefNameForAnonDecl())
    return TD->getName() == Name;
  return false;
}

static const FieldDecl *extractOffsetField(const Expr *E) {
  if (!E)
    return nullptr;
  class OffsetVisitor : public RecursiveASTVisitor<OffsetVisitor> {
  public:
    const FieldDecl *Found = nullptr;
    bool Ambiguous = false;
    bool VisitOffsetOfExpr(OffsetOfExpr *OOE) {
      if (OOE->getNumComponents() == 1 &&
          OOE->getComponent(0).getKind() == OffsetOfNode::Field &&
          OOE->getComponent(0).getField()) {
        const FieldDecl *FD = OOE->getComponent(0).getField()->getCanonicalDecl();
        if (Found && Found != FD)
          Ambiguous = true;
        Found = FD;
      }
      return true;
    }
    bool VisitMemberExpr(MemberExpr *ME) {
      if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
        FD = FD->getCanonicalDecl();
        if (Found && Found != FD)
          Ambiguous = true;
        Found = FD;
      }
      return true;
    }
  } V;
  V.TraverseStmt(const_cast<Expr *>(E));
  return V.Ambiguous ? nullptr : V.Found;
}

static const Expr *initFieldByName(const InitListExpr *ILE, StringRef Name) {
  if (!ILE)
    return nullptr;
  if (!ILE->isSemanticForm())
    if (const InitListExpr *Sem = ILE->getSemanticForm())
      ILE = Sem;
  const RecordDecl *RD = ILE->getType()->getAsRecordDecl();
  if (!RD)
    return nullptr;
  unsigned Idx = 0;
  for (const FieldDecl *FD : RD->fields()) {
    if (FD->getName() == Name)
      return Idx < ILE->getNumInits() ? ILE->getInit(Idx) : nullptr;
    ++Idx;
  }
  return nullptr;
}

static const FieldDecl *directMemberField(const Expr *E) {
  E = stripExpr(E);
  if (const auto *ME = dyn_cast_or_null<MemberExpr>(E))
    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
      return FD->getCanonicalDecl();
  return nullptr;
}

static bool isLifecycleFunctionName(StringRef Name) {
  return Name.ends_with("realize") || Name.ends_with("_realize") ||
         Name.ends_with("init") || Name.ends_with("_init") ||
         Name.ends_with("initfn") || Name.ends_with("instance_init") ||
         Name.starts_with("init_") || Name.starts_with("realize_") ||
         Name == "alloc" || Name.ends_with("_alloc");
}

static bool isAllocationCallee(StringRef Name) {
  return Name == "malloc" || Name == "calloc" || Name == "realloc" ||
         Name.starts_with("g_malloc") || Name.starts_with("g_try_malloc") ||
         Name.starts_with("g_new") || Name.starts_with("g_try_new") ||
         Name == "qemu_allocate_irqs" || Name == "timer_new_ns";
}

class QEMUStableCountFieldsChecker
    : public Checker<check::ASTDecl<TranslationUnitDecl>, check::PreCall,
                     check::RegionChanges> {
  mutable llvm::DenseSet<const FieldDecl *> StableFields;

public:
  void checkASTDecl(const TranslationUnitDecl *TU, AnalysisManager &,
                    BugReporter &) const {
    StableFields.clear();
    llvm::DenseSet<const FunctionDecl *> LifecycleFuncs;
    llvm::DenseSet<const FunctionDecl *> CallbackFuncs;
    llvm::DenseSet<const FieldDecl *> PropertyFields;
    llvm::DenseSet<const FieldDecl *> InitWrittenFields;
    llvm::DenseSet<const FieldDecl *> RuntimeWrittenFields;
    llvm::DenseSet<const FieldDecl *> AllocCountFields;

    // Pass 1: Discover Property tables (DEFINE_PROP_*), VMState fields,
    // TypeInfo.instance_init, DeviceClass->realize, and MemoryRegionOps callbacks.
    class RegistrationVisitor : public RecursiveASTVisitor<RegistrationVisitor> {
    public:
      llvm::DenseSet<const FunctionDecl *> &LifecycleFuncs;
      llvm::DenseSet<const FunctionDecl *> &CallbackFuncs;
      llvm::DenseSet<const FieldDecl *> &PropertyFields;
      llvm::DenseSet<const FieldDecl *> &RuntimeWrittenFields;

      RegistrationVisitor(llvm::DenseSet<const FunctionDecl *> &LF,
                          llvm::DenseSet<const FunctionDecl *> &CF,
                          llvm::DenseSet<const FieldDecl *> &PF,
                          llvm::DenseSet<const FieldDecl *> &RWF)
          : LifecycleFuncs(LF), CallbackFuncs(CF), PropertyFields(PF),
            RuntimeWrittenFields(RWF) {}

      static const FunctionDecl *extractFunc(const Expr *E) {
        E = stripExpr(E);
        if (const auto *UO = dyn_cast_or_null<UnaryOperator>(E))
          if (UO->getOpcode() == UO_AddrOf)
            E = stripExpr(UO->getSubExpr());
        if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(E))
          if (const auto *FD = dyn_cast<FunctionDecl>(DRE->getDecl()))
            return FD->getCanonicalDecl();
        return nullptr;
      }

      bool VisitInitListExpr(InitListExpr *ILE) {
        if (!ILE->isSemanticForm())
          return true;
        const RecordDecl *RD = ILE->getType()->getAsRecordDecl();
        if (!RD)
          return true;

        if (isRecordNamed(RD, "Property")) {
          if (const FieldDecl *FD =
                  extractOffsetField(initFieldByName(ILE, "offset")))
            if (FD->getType()->isIntegerType())
              PropertyFields.insert(FD);
        } else if (isRecordNamed(RD, "TypeInfo") ||
                   isRecordNamed(RD, "TypeImpl")) {
          for (StringRef K : {"instance_init", "class_init"})
            if (const FunctionDecl *Fn = extractFunc(initFieldByName(ILE, K)))
              LifecycleFuncs.insert(Fn);
        } else if (isRecordNamed(RD, "MemoryRegionOps")) {
          for (StringRef K :
               {"read", "write", "read_with_attrs", "write_with_attrs"})
            if (const FunctionDecl *Fn = extractFunc(initFieldByName(ILE, K)))
              CallbackFuncs.insert(Fn);
        } else if (isRecordNamed(RD, "VMStateField")) {
          // A VMState field migrated with vmstate_info_equal* validates equality
          // against a realize-time constant; ordinary VMState fields are mutated
          // on incoming load.
          bool IsEqual = false;
          if (const Expr *InfoE = stripExpr(initFieldByName(ILE, "info"))) {
            if (const auto *UO = dyn_cast<UnaryOperator>(InfoE))
              if (UO->getOpcode() == UO_AddrOf)
                InfoE = stripExpr(UO->getSubExpr());
            if (const auto *DRE = dyn_cast<DeclRefExpr>(InfoE))
              if (DRE->getDecl()->getName().contains("equal"))
                IsEqual = true;
          }
          if (const FieldDecl *FD =
                  extractOffsetField(initFieldByName(ILE, "offset"))) {
            if (FD->getType()->isIntegerType()) {
              if (IsEqual)
                PropertyFields.insert(FD);
              else
                RuntimeWrittenFields.insert(FD);
            }
          }
        }
        return true;
      }

      bool VisitBinaryOperator(BinaryOperator *BO) {
        if (BO->getOpcode() != BO_Assign)
          return true;
        if (const FieldDecl *LHS = directMemberField(BO->getLHS())) {
          if (LHS->getName() == "realize" &&
              isRecordNamed(LHS->getParent(), "DeviceClass")) {
            if (const FunctionDecl *Fn = extractFunc(BO->getRHS()))
              LifecycleFuncs.insert(Fn);
          }
        }
        return true;
      }
    } RegV(LifecycleFuncs, CallbackFuncs, PropertyFields, RuntimeWrittenFields);
    RegV.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));

    // Pass 2: Inspect every function body in TU for field writes and init-time
    // allocation size uses.
    for (const Decl *D : TU->decls()) {
      const auto *FD = dyn_cast<FunctionDecl>(D);
      if (!FD || !FD->hasBody())
        continue;
      const FunctionDecl *Canon = FD->getCanonicalDecl();
      bool IsLifecycle =
          !CallbackFuncs.contains(Canon) &&
          (LifecycleFuncs.contains(Canon) ||
           (FD->getIdentifier() && isLifecycleFunctionName(FD->getName())));

      class BodyVisitor : public RecursiveASTVisitor<BodyVisitor> {
      public:
        bool IsLifecycle;
        llvm::DenseSet<const FieldDecl *> &InitWritten;
        llvm::DenseSet<const FieldDecl *> &RuntimeWritten;
        llvm::DenseSet<const FieldDecl *> &AllocCounts;

        BodyVisitor(bool IL, llvm::DenseSet<const FieldDecl *> &IW,
                    llvm::DenseSet<const FieldDecl *> &RW,
                    llvm::DenseSet<const FieldDecl *> &AC)
            : IsLifecycle(IL), InitWritten(IW), RuntimeWritten(RW),
              AllocCounts(AC) {}

        void recordWrite(const FieldDecl *Field) {
          if (!Field || !Field->getType()->isIntegerType())
            return;
          if (IsLifecycle)
            InitWritten.insert(Field);
          else
            RuntimeWritten.insert(Field);
        }

        bool VisitBinaryOperator(BinaryOperator *BO) {
          if (BO->isAssignmentOp())
            recordWrite(directMemberField(BO->getLHS()));
          return true;
        }

        bool VisitUnaryOperator(UnaryOperator *UO) {
          if (UO->isIncrementDecrementOp())
            recordWrite(directMemberField(UO->getSubExpr()));
          return true;
        }

        bool VisitCallExpr(CallExpr *CE) {
          const FunctionDecl *Callee = CE->getDirectCallee();
          StringRef CName =
              (Callee && Callee->getIdentifier()) ? Callee->getName() : "";

          // Address of field passed to non-const pointer parameter may mutate it.
          for (unsigned I = 0; I < CE->getNumArgs(); ++I) {
            const Expr *Arg = stripExpr(CE->getArg(I));
            if (const auto *UO = dyn_cast_or_null<UnaryOperator>(Arg)) {
              if (UO->getOpcode() == UO_AddrOf) {
                if (const FieldDecl *F = directMemberField(UO->getSubExpr())) {
                  bool ReadOnly = false;
                  if (Callee && I < Callee->getNumParams()) {
                    QualType PT = Callee->getParamDecl(I)->getType();
                    ReadOnly = PT->isPointerType() &&
                               PT->getPointeeType().isConstQualified();
                  }
                  if (!ReadOnly)
                    recordWrite(F);
                }
              }
            }
          }

          // Allocation helper reading an integer field as element/byte count.
          if (IsLifecycle && isAllocationCallee(CName)) {
            class FieldReadFinder
                : public RecursiveASTVisitor<FieldReadFinder> {
            public:
              llvm::DenseSet<const FieldDecl *> &Out;
              explicit FieldReadFinder(llvm::DenseSet<const FieldDecl *> &O)
                  : Out(O) {}
              bool VisitMemberExpr(MemberExpr *ME) {
                if (const auto *F = dyn_cast<FieldDecl>(ME->getMemberDecl()))
                  if (F->getType()->isIntegerType())
                    Out.insert(F->getCanonicalDecl());
                return true;
              }
            } Finder(AllocCounts);
            for (const Expr *Arg : CE->arguments())
              Finder.TraverseStmt(const_cast<Expr *>(Arg));
          }
          return true;
        }
      } BV(IsLifecycle, InitWrittenFields, RuntimeWrittenFields,
           AllocCountFields);
      BV.TraverseStmt(FD->getBody());
    }

    for (const FieldDecl *F : PropertyFields)
      if (!RuntimeWrittenFields.contains(F))
        StableFields.insert(F);
    for (const FieldDecl *F : InitWrittenFields)
      if (!RuntimeWrittenFields.contains(F))
        StableFields.insert(F);
    for (const FieldDecl *F : AllocCountFields)
      if (!RuntimeWrittenFields.contains(F))
        StableFields.insert(F);
  }

  void checkPreCall(const CallEvent &Call, CheckerContext &C) const {
    if (StableFields.empty())
      return;
    ProgramStateRef State = C.getState();
    bool Changed = false;
    for (unsigned I = 0, E = Call.getNumArgs(); I != E; ++I) {
      const Expr *ArgExpr = Call.getArgExpr(I);
      if (!ArgExpr)
        continue;
      QualType T = ArgExpr->getType();
      if (!T->isPointerType())
        continue;
      const RecordDecl *RD = T->getPointeeType()->getAsRecordDecl();
      if (!RD || !RD->isCompleteDefinition())
        continue;
      SVal Arg = Call.getArgSVal(I);
      if (!Arg.getAs<Loc>())
        continue;
      for (const FieldDecl *FD : RD->fields()) {
        if (!FD->getType()->isIntegerType() ||
            !StableFields.contains(FD->getCanonicalDecl()))
          continue;
        SVal FieldLoc = State->getLValue(FD, Arg);
        const auto *FR = dyn_cast_or_null<FieldRegion>(FieldLoc.getAsRegion());
        if (!FR)
          continue;
        SVal Value = State->getSVal(FieldLoc.castAs<Loc>());
        if (Value.isUnknownOrUndef())
          continue;
        State = State->set<QEMUStableCountValues>(FR, Value);
        Changed = true;
      }
    }
    if (Changed)
      C.addTransition(State);
  }

  ProgramStateRef
  checkRegionChanges(ProgramStateRef State, const InvalidatedSymbols *,
                     ArrayRef<const MemRegion *>,
                     ArrayRef<const MemRegion *> InvalidatedRegions,
                     const StackFrame *SF, const CallEvent *Call) const {
    if (!Call)
      return State;
    for (const auto &Entry : State->get<QEMUStableCountValues>()) {
      for (const MemRegion *Region : InvalidatedRegions) {
        if (Region && Entry.first->isSubRegionOf(Region->StripCasts())) {
          State = State->bindLoc(loc::MemRegionVal(Entry.first), Entry.second,
                                 SF);
          break;
        }
      }
    }
    return State;
  }
};

} // namespace

void ento::registerQEMUStableCountFieldsChecker(CheckerManager &Mgr) {
  Mgr.registerChecker<QEMUStableCountFieldsChecker>();
}

bool ento::shouldRegisterQEMUStableCountFieldsChecker(const CheckerManager &) {
  return true;
}

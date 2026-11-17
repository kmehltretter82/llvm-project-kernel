//===- QEMUDeviceLifecycleChecker.cpp ----------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// AST-level checker (alpha.qemu.DeviceLifecycle) targeting QEMU QOM/qdev
// realize, errp, and teardown lifecycle bugs where valid user CLI / QMP input
// crashes QEMU:
//
//   1. Silent realize early-return leaving required pointer NULL (Finding 114
//      vmbus-bridge shape): a void realize(..., Error **errp) path calls
//      error_report/warn_report (or returns early without setting errp),
//      leaving the device marked realized while skipping initialization of a
//      pointer field unconditionally migrated via VMS_POINTER or dereferenced
//      in unrealize/exit.
//   2. Double error_setg* on already-populated errp (Finding 115
//      vhost-user-scmi shape): passing errp directly to a helper guaranteed to
//      populate *errp on failure (e.g. vhost_dev_init, qdev_realize, etc. or a
//      same-TU error-setting helper) and then calling error_setg* on the same
//      errp in the failure branch, triggering assert(*errp == NULL).
//   3. MSI-X teardown order inversion (Finding 113 rocker shape): calling
//      msix_uninit / msix_uninit_exclusive_bar before msix_vector_unuse, which
//      zeros dev->msix_entries_nr and triggers assert(vector < msix_entries_nr).
//   4. User-creatable device realize asserting QOM link/property pointer
//      (Finding 116 pnv-nmmu shape): a non-abstract user-creatable device
//      executes an unguarded assert(s->prop_ptr) in realize instead of
//      returning an error via error_setg(errp, ...).
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DynamicRecursiveASTVisitor.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "clang/Basic/SourceManager.h"
#include "clang/Lex/Lexer.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugReporter.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugType.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/AnalysisManager.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdint>
#include <optional>
#include <string>

using namespace clang;
using namespace ento;

namespace {

static constexpr uint64_t VMS_POINTER = 0x002;
static constexpr uint64_t VMS_ALLOC = 0x2000;
static constexpr uint64_t VMS_END = 0x20000;

static const Expr *stripCasts(const Expr *E) {
  if (!E)
    return nullptr;
  E = E->IgnoreParenImpCasts();
  while (const auto *CE = dyn_cast<ConstantExpr>(E))
    E = CE->getSubExpr()->IgnoreParenImpCasts();
  return E->IgnoreParenCasts();
}

static const InitListExpr *semanticInit(const Expr *E) {
  E = stripCasts(E);
  if (!E)
    return nullptr;
  const auto *ILE = dyn_cast<InitListExpr>(E);
  if (!ILE)
    return nullptr;
  if (!ILE->isSemanticForm())
    if (const InitListExpr *Sem = ILE->getSemanticForm())
      ILE = Sem;
  return ILE;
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

static const Expr *fieldInit(const InitListExpr *ILE, StringRef Name) {
  ILE = semanticInit(ILE);
  if (!ILE)
    return nullptr;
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

static const InitListExpr *arrayInit(const Expr *E) {
  E = stripCasts(E);
  if (!E)
    return nullptr;
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
      if (VD->hasInit())
        E = stripCasts(VD->getInit());
  if (const auto *CL = dyn_cast_or_null<CompoundLiteralExpr>(E))
    E = stripCasts(CL->getInitializer());
  return semanticInit(E);
}

static std::optional<int64_t> intVal(const Expr *E, const ASTContext &Ctx) {
  if (!E || isa<ImplicitValueInitExpr>(E))
    return 0;
  if (std::optional<llvm::APSInt> V = E->getIntegerConstantExpr(Ctx))
    return V->getSExtValue();
  return std::nullopt;
}

static bool isNull(const Expr *E, ASTContext &Ctx) {
  if (!E || isa<ImplicitValueInitExpr>(E))
    return true;
  return E->isNullPointerConstant(Ctx, Expr::NPC_ValueDependentIsNotNull) !=
         Expr::NPCK_NotNull;
}

static std::string strLit(const Expr *E) {
  E = stripCasts(E);
  if (!E)
    return "";
  if (const auto *SL = dyn_cast<StringLiteral>(E))
    return SL->getString().str();
  return "";
}

static const FunctionDecl *refFunc(const Expr *E) {
  E = stripCasts(E);
  if (!E)
    return nullptr;
  if (const auto *UO = dyn_cast<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripCasts(UO->getSubExpr());
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *FD = dyn_cast<FunctionDecl>(DRE->getDecl()))
      return FD->getDefinition() ? FD->getDefinition() : FD->getCanonicalDecl();
  return nullptr;
}

static StringRef calleeName(const CallExpr *CE) {
  if (!CE)
    return "";
  if (const FunctionDecl *FD = CE->getDirectCallee())
    if (FD->getIdentifier())
      return FD->getName();
  return "";
}

static const FieldDecl *extractOffsetField(const Expr *E) {
  if (!E)
    return nullptr;
  class Finder : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *Found = nullptr;
    unsigned Count = 0;
    bool VisitOffsetOfExpr(OffsetOfExpr *OOE) override {
      ++Count;
      if (OOE->getNumComponents() == 1 &&
          OOE->getComponent(0).getKind() == OffsetOfNode::Field &&
          OOE->getComponent(0).getField()) {
        Found = OOE->getComponent(0).getField()->getCanonicalDecl();
      }
      return true;
    }
  } F;
  F.TraverseStmt(const_cast<Expr *>(E));
  return F.Count == 1 ? F.Found : nullptr;
}

static bool isErrorPointerPointerType(QualType T) {
  T = T.getCanonicalType().getUnqualifiedType();
  const auto *PT1 = T->getAs<PointerType>();
  if (!PT1)
    return false;
  const auto *PT2 = PT1->getPointeeType()->getAs<PointerType>();
  if (!PT2)
    return false;
  const RecordDecl *RD = PT2->getPointeeType()->getAsRecordDecl();
  return RD && RD->getName() == "Error";
}

static bool isErrorSettingFunctionName(StringRef Name) {
  return Name == "error_setg" || Name == "error_setg_internal" ||
         Name == "error_setg_errno" || Name == "error_setg_errno_internal" ||
         Name == "error_setg_win32" || Name == "error_setg_win32_internal" ||
         Name == "error_setg_file_open" ||
         Name == "error_setg_file_open_internal" || Name == "error_set" ||
         Name == "error_set_internal" || Name == "error_setv" ||
         Name == "error_propagate" || Name == "error_propagate_prepend";
}

// Known QEMU APIs guaranteed to populate *errp whenever they return failure.
static bool isKnownErrpPopulatingCallee(StringRef Name) {
  static const llvm::StringSet<> Known = {
      "vhost_dev_init",
      "vhost_user_init",
      "qdev_realize",
      "qdev_realize_and_unref",
      "sysbus_realize",
      "sysbus_realize_and_unref",
      "pci_realize_and_unref",
      "usb_realize_and_unref",
      "usb_claim_port",
      "qemu_chr_fe_init",
      "memory_region_init_ram",
      "memory_region_init_rom",
      "memory_region_init_ram_nomigrate",
      "memory_region_init_rom_nomigrate",
      "object_property_set_bool",
      "object_property_set_int",
      "object_property_set_uint",
      "object_property_set_str",
      "object_property_set_link",
      "blk_set_perm",
  };
  return Known.contains(Name);
}

static bool sameTUCalleeAlwaysSetsErrpOnFailure(const FunctionDecl *Callee,
                                                unsigned ErrpArgIdx) {
  if (!Callee)
    return false;
  const FunctionDecl *Def = Callee->getDefinition();
  if (!Def || !Def->hasBody() || ErrpArgIdx >= Def->getNumParams())
    return false;
  const ParmVarDecl *ErrpParam = Def->getParamDecl(ErrpArgIdx);
  if (!isErrorPointerPointerType(ErrpParam->getType()))
    return false;

  // Check if Def calls error_set* or error_propagate* with ErrpParam, and has
  // at least one negative/false return immediately preceded by setting ErrpParam.
  class CalleeChecker : public DynamicRecursiveASTVisitor {
  public:
    const ParmVarDecl *ErrpP;
    bool SawErrSet = false;
    bool SawBareErrorReturn = false;

    explicit CalleeChecker(const ParmVarDecl *P) : ErrpP(P) {}

    bool argIsErrp(const Expr *E) const {
      E = stripCasts(E);
      if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(E))
        return DRE->getDecl()->getCanonicalDecl() == ErrpP->getCanonicalDecl();
      return false;
    }

    bool stmtSetsErrp(const Stmt *S) const {
      if (!S)
        return false;
      class SScan : public DynamicRecursiveASTVisitor {
      public:
        const CalleeChecker &Parent;
        bool Hit = false;
        explicit SScan(const CalleeChecker &P) : Parent(P) {}
        bool VisitCallExpr(CallExpr *CE) override {
          StringRef N = calleeName(CE);
          if (isErrorSettingFunctionName(N) || isKnownErrpPopulatingCallee(N)) {
            for (const Expr *A : CE->arguments()) {
              if (Parent.argIsErrp(A)) {
                Hit = true;
                return false;
              }
            }
          }
          return true;
        }
      } Sc(*this);
      Sc.TraverseStmt(const_cast<Stmt *>(S));
      return Sc.Hit;
    }

    bool VisitCompoundStmt(CompoundStmt *CS) override {
      bool BlockSetErrp = false;
      for (const Stmt *St : CS->body()) {
        if (stmtSetsErrp(St))
          BlockSetErrp = true;
        if (const auto *RS = dyn_cast<ReturnStmt>(St)) {
          const Expr *RV = stripCasts(RS->getRetValue());
          if (const auto *UO = dyn_cast_or_null<UnaryOperator>(RV)) {
            if (UO->getOpcode() == UO_Minus) {
              if (BlockSetErrp)
                SawErrSet = true;
              else
                SawBareErrorReturn = true;
            }
          } else if (const auto *IL = dyn_cast_or_null<IntegerLiteral>(RV)) {
            if (DefReturnsBool && IL->getValue() == 0) {
              if (BlockSetErrp)
                SawErrSet = true;
              else
                SawBareErrorReturn = true;
            }
          }
        }
      }
      return true;
    }
    bool DefReturnsBool = false;
  } CC(ErrpParam);
  CC.DefReturnsBool = Def->getReturnType()->isBooleanType();
  CC.TraverseStmt(Def->getBody());
  return CC.SawErrSet && !CC.SawBareErrorReturn;
}

static bool exprIsSameVar(const Expr *E, const ValueDecl *VD) {
  E = stripCasts(E);
  if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(E))
    return DRE->getDecl()->getCanonicalDecl() == VD->getCanonicalDecl();
  return false;
}

static bool stmtTouchesVar(const Stmt *S, const ValueDecl *VD) {
  if (!S || !VD)
    return false;
  const ValueDecl *Canon = cast<ValueDecl>(VD->getCanonicalDecl());
  class VTouch : public DynamicRecursiveASTVisitor {
  public:
    const ValueDecl *Canon;
    bool Hit = false;
    explicit VTouch(const ValueDecl *C) : Canon(C) {}
    bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
      if (DRE->getDecl() && DRE->getDecl()->getCanonicalDecl() == Canon) {
        Hit = true;
        return false;
      }
      return true;
    }
  } VT(Canon);
  VT.TraverseStmt(const_cast<Stmt *>(S));
  return VT.Hit;
}

static bool stmtCallsErrorReportWithoutErrp(const Stmt *S) {
  if (!S)
    return false;
  class ERScan : public DynamicRecursiveASTVisitor {
  public:
    bool Hit = false;
    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if (N == "error_report" || N == "warn_report" || N == "error_printf") {
        Hit = true;
        return false;
      }
      return true;
    }
  } Sc;
  Sc.TraverseStmt(const_cast<Stmt *>(S));
  return Sc.Hit;
}

static bool stmtClearsErrp(const Stmt *S, const ValueDecl *ErrpVD) {
  if (!S)
    return false;
  class ClrScan : public DynamicRecursiveASTVisitor {
  public:
    const ValueDecl *ErrpVD;
    bool Hit = false;
    explicit ClrScan(const ValueDecl *V) : ErrpVD(V) {}
    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if (N == "error_free" || N == "error_report_err" ||
          N == "warn_report_err") {
        if (CE->getNumArgs() >= 1 && stmtTouchesVar(CE->getArg(0), ErrpVD)) {
          Hit = true;
          return false;
        }
      }
      return true;
    }
    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() == BO_Assign) {
        const auto *UO = dyn_cast_or_null<UnaryOperator>(stripCasts(BO->getLHS()));
        if (UO && UO->getOpcode() == UO_Deref &&
            exprIsSameVar(UO->getSubExpr(), ErrpVD)) {
          Hit = true;
          return false;
        }
      }
      return true;
    }
  } Sc(ErrpVD);
  Sc.TraverseStmt(const_cast<Stmt *>(S));
  return Sc.Hit;
}

struct DeviceTypeSummary {
  std::string Name;
  std::string ParentName;
  bool Abstract = false;
  bool ExplicitUserCreatableTrue = false;
  bool ExplicitUserCreatableFalse = false;
  const FunctionDecl *ClassInitFn = nullptr;
  const FunctionDecl *InstanceInitFn = nullptr;
  const FunctionDecl *RealizeFn = nullptr;
  const FunctionDecl *UnrealizeFn = nullptr;
  llvm::DenseSet<const FieldDecl *> PropFields;
};

class QEMUDeviceLifecycleChecker
    : public Checker<check::ASTDecl<TranslationUnitDecl>> {

  void emitDiag(BugReporter &BR, ASTContext &Ctx, const Decl *D,
                SourceLocation Loc, SourceRange Range, StringRef BugName,
                StringRef Msg) const {
    PathDiagnosticLocation PDLoc(Loc, Ctx.getSourceManager());
    SmallVector<SourceRange, 1> Ranges;
    if (Range.isValid())
      Ranges.push_back(Range);
    BR.EmitBasicReport(D, this, BugName, "QEMU device lifecycle", Msg, PDLoc,
                       Ranges);
  }

  // Collect unconditional VMS_POINTER fields across all VMStateDescriptions in TU.
  llvm::DenseSet<const FieldDecl *>
  collectUnconditionalVMSPointerFields(const TranslationUnitDecl *TU,
                                       ASTContext &Ctx) const {
    llvm::DenseSet<const FieldDecl *> Out;
    class VVisitor : public DynamicRecursiveASTVisitor {
    public:
      ASTContext &Ctx;
      llvm::DenseSet<const FieldDecl *> &Out;
      VVisitor(ASTContext &Ctx, llvm::DenseSet<const FieldDecl *> &Out)
          : Ctx(Ctx), Out(Out) {}
      bool VisitVarDecl(VarDecl *VD) override {
        if (!VD->hasInit())
          return true;
        const RecordDecl *RD = VD->getType()->getAsRecordDecl();
        if (!isRecordNamed(RD, "VMStateDescription"))
          return true;
        const InitListExpr *ILE = semanticInit(VD->getInit());
        if (!ILE)
          return true;
        if (intVal(fieldInit(ILE, "unmigratable"), Ctx).value_or(0) != 0)
          return true;
        if (!isNull(fieldInit(ILE, "needed"), Ctx))
          return true;
        const InitListExpr *Fields = arrayInit(fieldInit(ILE, "fields"));
        if (!Fields)
          return true;
        for (const Expr *FE : Fields->inits()) {
          const InitListExpr *FI = semanticInit(FE);
          if (!FI)
            continue;
          uint64_t Fl = static_cast<uint64_t>(
              intVal(fieldInit(FI, "flags"), Ctx).value_or(0));
          if (Fl & VMS_END)
            break;
          if (!(Fl & VMS_POINTER) || (Fl & VMS_ALLOC))
            continue;
          if (!isNull(fieldInit(FI, "field_exists"), Ctx))
            continue;
          if (const FieldDecl *FD = extractOffsetField(fieldInit(FI, "offset")))
            Out.insert(FD);
        }
        return true;
      }
    } VV(Ctx, Out);
    VV.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
    return Out;
  }

  SmallVector<DeviceTypeSummary, 8>
  collectDeviceTypes(const TranslationUnitDecl *TU, ASTContext &Ctx) const {
    SourceManager &SM = Ctx.getSourceManager();
    SmallVector<DeviceTypeSummary, 8> Types;

    // Collect all Property arrays -> FieldDecl offsets.
    llvm::DenseMap<const VarDecl *, llvm::DenseSet<const FieldDecl *>>
        PropArrayFields;
    class PropVisitor : public DynamicRecursiveASTVisitor {
    public:
      llvm::DenseMap<const VarDecl *, llvm::DenseSet<const FieldDecl *>> &Map;
      explicit PropVisitor(
          llvm::DenseMap<const VarDecl *, llvm::DenseSet<const FieldDecl *>> &M)
          : Map(M) {}
      bool VisitVarDecl(VarDecl *VD) override {
        if (!VD->hasInit())
          return true;
        const auto *AT = VD->getASTContext().getAsArrayType(VD->getType());
        if (!AT)
          return true;
        const RecordDecl *ERD = AT->getElementType()->getAsRecordDecl();
        if (!isRecordNamed(ERD, "Property"))
          return true;
        const InitListExpr *ILE = semanticInit(VD->getInit());
        if (!ILE)
          return true;
        auto &FieldSet = Map[VD->getCanonicalDecl()];
        for (const Expr *Elem : ILE->inits()) {
          if (const InitListExpr *EI = semanticInit(Elem)) {
            if (const FieldDecl *FD =
                    extractOffsetField(fieldInit(EI, "offset")))
              FieldSet.insert(FD);
          }
        }
        return true;
      }
    } PV(PropArrayFields);
    PV.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));

    class TypeVisitor : public DynamicRecursiveASTVisitor {
    public:
      ASTContext &Ctx;
      SourceManager &SM;
      const llvm::DenseMap<const VarDecl *, llvm::DenseSet<const FieldDecl *>>
          &PropArrayFields;
      SmallVector<DeviceTypeSummary, 8> &Types;
      llvm::DenseSet<const InitListExpr *> Seen;

      TypeVisitor(
          ASTContext &Ctx, SourceManager &SM,
          const llvm::DenseMap<const VarDecl *,
                               llvm::DenseSet<const FieldDecl *>> &PAF,
          SmallVector<DeviceTypeSummary, 8> &Types)
          : Ctx(Ctx), SM(SM), PropArrayFields(PAF), Types(Types) {}

      bool VisitInitListExpr(InitListExpr *ILE) override {
        const InitListExpr *Sem = semanticInit(ILE);
        if (!Sem || !Seen.insert(Sem).second)
          return true;
        if (!SM.isInMainFile(SM.getExpansionLoc(Sem->getBeginLoc())))
          return true;
        const RecordDecl *RD = Sem->getType()->getAsRecordDecl();
        if (!isRecordNamed(RD, "TypeInfo"))
          return true;

        DeviceTypeSummary Sum;
        Sum.Name = strLit(fieldInit(Sem, "name"));
        Sum.ParentName = strLit(fieldInit(Sem, "parent"));
        Sum.Abstract = intVal(fieldInit(Sem, "abstract"), Ctx).value_or(0) != 0;
        Sum.InstanceInitFn = refFunc(fieldInit(Sem, "instance_init"));
        Sum.ClassInitFn = refFunc(fieldInit(Sem, "class_init"));

        if (Sum.ClassInitFn && Sum.ClassInitFn->hasBody()) {
          class ClassInitScan : public DynamicRecursiveASTVisitor {
          public:
            ASTContext &Ctx;
            DeviceTypeSummary &Sum;
            const llvm::DenseMap<const VarDecl *,
                                 llvm::DenseSet<const FieldDecl *>> &PAF;
            ClassInitScan(
                ASTContext &Ctx, DeviceTypeSummary &Sum,
                const llvm::DenseMap<const VarDecl *,
                                     llvm::DenseSet<const FieldDecl *>> &PAF)
                : Ctx(Ctx), Sum(Sum), PAF(PAF) {}

            bool VisitBinaryOperator(BinaryOperator *BO) override {
              if (BO->getOpcode() != BO_Assign)
                return true;
              const auto *ME =
                  dyn_cast_or_null<MemberExpr>(stripCasts(BO->getLHS()));
              if (!ME || !ME->getMemberDecl())
                return true;
              StringRef M = ME->getMemberDecl()->getName();
              if (M == "realize" || M == "device_realize") {
                if (const FunctionDecl *F = refFunc(BO->getRHS()))
                  Sum.RealizeFn = F;
              } else if (M == "unrealize" || M == "device_unrealize" ||
                         M == "exit") {
                if (const FunctionDecl *F = refFunc(BO->getRHS()))
                  Sum.UnrealizeFn = F;
              } else if (M == "user_creatable") {
                if (std::optional<int64_t> V = intVal(BO->getRHS(), Ctx)) {
                  if (*V == 0)
                    Sum.ExplicitUserCreatableFalse = true;
                  else
                    Sum.ExplicitUserCreatableTrue = true;
                }
              }
              return true;
            }

            bool VisitCallExpr(CallExpr *CE) override {
              StringRef CName = calleeName(CE);
              if ((CName == "device_class_set_props" ||
                   CName == "device_class_set_props_n") &&
                  CE->getNumArgs() >= 2) {
                const Expr *A = stripCasts(CE->getArg(1));
                if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(A)) {
                  if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl())) {
                    auto It = PAF.find(VD->getCanonicalDecl());
                    if (It != PAF.end()) {
                      for (const FieldDecl *FD : It->second)
                        Sum.PropFields.insert(FD);
                    }
                  }
                }
              }
              return true;
            }
          } CIS(Ctx, Sum, PropArrayFields);
          CIS.TraverseStmt(Sum.ClassInitFn->getBody());
        }
        Types.push_back(std::move(Sum));
        return true;
      }
    } TV(Ctx, SM, PropArrayFields, Types);
    TV.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
    return Types;
  }

  // Rule D1: Silent return in realize leaving required VMS_POINTER NULL.
  void checkRuleD1SilentRealizeReturn(
      const TranslationUnitDecl *TU,
      const llvm::DenseSet<const FieldDecl *> &RequiredVMSPtrs,
      ArrayRef<DeviceTypeSummary> Types, ASTContext &Ctx,
      BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();
    llvm::DenseSet<const FunctionDecl *> RealizeFns;
    for (const DeviceTypeSummary &T : Types)
      if (T.RealizeFn && T.RealizeFn->hasBody())
        RealizeFns.insert(T.RealizeFn);

    for (const Decl *D : TU->decls()) {
      const auto *FD = dyn_cast<FunctionDecl>(D);
      if (!FD || !FD->doesThisDeclarationHaveABody() || !FD->getIdentifier())
        continue;
      if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
        continue;
      if (FD->getName().ends_with("_realize"))
        RealizeFns.insert(FD);
    }

    for (const FunctionDecl *RFn : RealizeFns) {
      if (!RFn->getReturnType()->isVoidType() || RFn->getNumParams() < 2)
        continue;
      const ParmVarDecl *ErrpP = RFn->getParamDecl(RFn->getNumParams() - 1);
      if (!isErrorPointerPointerType(ErrpP->getType()))
        continue;
      const auto *Body = dyn_cast_or_null<CompoundStmt>(RFn->getBody());
      if (!Body)
        continue;

      SmallVector<const Stmt *, 16> Stmts(Body->body().begin(),
                                          Body->body().end());
      for (size_t I = 0; I < Stmts.size(); ++I) {
        const auto *IFS = dyn_cast<IfStmt>(Stmts[I]);
        if (!IFS || IFS->getElse())
          continue;
        const Stmt *ThenS = IFS->getThen();
        // Check if ThenS unconditionally ends in `return;` without touching errp
        bool EndsInReturn = isa<ReturnStmt>(ThenS);
        if (const auto *TC = dyn_cast<CompoundStmt>(ThenS)) {
          if (!TC->body_empty() && isa<ReturnStmt>(TC->body_back()))
            EndsInReturn = true;
        }
        if (!EndsInReturn)
          continue;
        if (stmtTouchesVar(IFS->getCond(), ErrpP) ||
            stmtTouchesVar(ThenS, ErrpP))
          continue;
        if (!stmtCallsErrorReportWithoutErrp(ThenS))
          continue;

        // Check if any subsequent statement in Body assigns a RequiredVMSPtrs
        // field!
        const FieldDecl *SkippedVMSPtr = nullptr;
        for (size_t J = I + 1; J < Stmts.size() && !SkippedVMSPtr; ++J) {
          class PtrAssignFinder : public DynamicRecursiveASTVisitor {
          public:
            const llvm::DenseSet<const FieldDecl *> &Req;
            const FieldDecl *Hit = nullptr;
            explicit PtrAssignFinder(
                const llvm::DenseSet<const FieldDecl *> &Req)
                : Req(Req) {}
            bool VisitBinaryOperator(BinaryOperator *BO) override {
              if (BO->getOpcode() != BO_Assign)
                return true;
              if (const auto *ME =
                      dyn_cast_or_null<MemberExpr>(stripCasts(BO->getLHS()))) {
                if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
                  if (Req.contains(FD->getCanonicalDecl())) {
                    Hit = FD->getCanonicalDecl();
                    return false;
                  }
                }
              }
              return true;
            }
          } PAF(RequiredVMSPtrs);
          PAF.TraverseStmt(const_cast<Stmt *>(Stmts[J]));
          SkippedVMSPtr = PAF.Hit;
        }

        if (SkippedVMSPtr) {
          SmallString<256> Msg;
          llvm::raw_svector_ostream OS(Msg);
          OS << "realize function '" << RFn->getName()
             << "' logs an error and returns without setting '"
             << ErrpP->getName()
             << "', leaving the device realized with required VMS_POINTER "
                "field '"
             << SkippedVMSPtr->getName() << "' equal to NULL";
          emitDiag(BR, Ctx, RFn, IFS->getIfLoc(), IFS->getSourceRange(),
                   "Silent realize return leaves required VMS_POINTER NULL",
                   Msg);
        }
      }
    }
  }

  // Rule D2: Double error_setg* on already-populated errp.
  void checkRuleD2DoubleErrpSet(const TranslationUnitDecl *TU, ASTContext &Ctx,
                                BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();

    class DoubleErrpVisitor : public DynamicRecursiveASTVisitor {
    public:
      const QEMUDeviceLifecycleChecker &Checker;
      ASTContext &Ctx;
      SourceManager &SM;
      BugReporter &BR;
      const FunctionDecl *CurrentFn = nullptr;

      DoubleErrpVisitor(const QEMUDeviceLifecycleChecker &Checker,
                        ASTContext &Ctx, SourceManager &SM, BugReporter &BR)
          : Checker(Checker), Ctx(Ctx), SM(SM), BR(BR) {}

      bool TraverseFunctionDecl(FunctionDecl *FD) override {
        if (!FD || !FD->doesThisDeclarationHaveABody())
          return true;
        if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
          return true;
        const FunctionDecl *Saved = CurrentFn;
        CurrentFn = FD;
        bool Ret = DynamicRecursiveASTVisitor::TraverseFunctionDecl(FD);
        CurrentFn = Saved;
        return Ret;
      }

      const CallExpr *matchErrpPopulatingCall(const Expr *E,
                                              const ValueDecl *&ErrpOut) const {
        E = stripCasts(E);
        const auto *CE = dyn_cast_or_null<CallExpr>(E);
        if (!CE)
          return nullptr;
        StringRef Name = calleeName(CE);
        const FunctionDecl *Callee = CE->getDirectCallee();
        for (unsigned I = 0; I < CE->getNumArgs(); ++I) {
          const Expr *Arg = stripCasts(CE->getArg(I));
          const auto *DRE = dyn_cast_or_null<DeclRefExpr>(Arg);
          const ValueDecl *VD = DRE ? DRE->getDecl() : nullptr;
          if (!VD) {
            if (const auto *UO = dyn_cast_or_null<UnaryOperator>(Arg)) {
              if (UO->getOpcode() == UO_AddrOf)
                if (const auto *SubDRE =
                        dyn_cast_or_null<DeclRefExpr>(stripCasts(UO->getSubExpr())))
                  VD = SubDRE->getDecl();
            }
          }
          if (!VD)
            continue;
          if (!isErrorPointerPointerType(Arg->getType()))
            continue;
          if (isKnownErrpPopulatingCallee(Name) ||
              sameTUCalleeAlwaysSetsErrpOnFailure(Callee, I)) {
            ErrpOut = cast<ValueDecl>(VD->getCanonicalDecl());
            return CE;
          }
        }
        return nullptr;
      }

      const CallExpr *findSecondErrorSet(const Stmt *FailBranch,
                                         const ValueDecl *ErrpVD) const {
        if (!FailBranch)
          return nullptr;
        SmallVector<const Stmt *, 8> Stmts;
        if (const auto *CS = dyn_cast<CompoundStmt>(FailBranch))
          Stmts.append(CS->body().begin(), CS->body().end());
        else
          Stmts.push_back(FailBranch);

        for (const Stmt *St : Stmts) {
          if (stmtClearsErrp(St, ErrpVD))
            return nullptr; // Explicitly freed/cleared before re-setting!
          class SecondFinder : public DynamicRecursiveASTVisitor {
          public:
            const ValueDecl *ErrpVD;
            const CallExpr *Found = nullptr;
            explicit SecondFinder(const ValueDecl *V) : ErrpVD(V) {}
            bool VisitCallExpr(CallExpr *CE) override {
              if (!isErrorSettingFunctionName(calleeName(CE)) ||
                  CE->getNumArgs() == 0)
                return true;
              const Expr *Dst = stripCasts(CE->getArg(0));
              if (exprIsSameVar(Dst, ErrpVD)) {
                Found = CE;
                return false;
              }
              if (const auto *UO = dyn_cast_or_null<UnaryOperator>(Dst)) {
                if (UO->getOpcode() == UO_AddrOf &&
                    exprIsSameVar(UO->getSubExpr(), ErrpVD)) {
                  Found = CE;
                  return false;
                }
              }
              return true;
            }
          } SF(ErrpVD);
          SF.TraverseStmt(const_cast<Stmt *>(St));
          if (SF.Found)
            return SF.Found;
        }
        return nullptr;
      }

      bool isFailureCondForVar(const Expr *Cond, const VarDecl *RetVD) const {
        Cond = stripCasts(Cond);
        if (!Cond)
          return false;
        if (const auto *UO = dyn_cast<UnaryOperator>(Cond)) {
          if (UO->getOpcode() == UO_LNot)
            return exprIsSameVar(UO->getSubExpr(), RetVD);
        }
        if (const auto *BO = dyn_cast<BinaryOperator>(Cond)) {
          if (BO->getOpcode() == BO_LT || BO->getOpcode() == BO_NE) {
            if (exprIsSameVar(BO->getLHS(), RetVD))
              if (std::optional<int64_t> V = intVal(BO->getRHS(), Ctx))
                if (*V == 0)
                  return true;
          }
        }
        if (RetVD->getType()->isIntegerType() &&
            !RetVD->getType()->isBooleanType() && exprIsSameVar(Cond, RetVD))
          return true;
        return false;
      }

      bool VisitCompoundStmt(CompoundStmt *CS) override {
        if (!CurrentFn)
          return true;
        SmallVector<const Stmt *, 16> Stmts(CS->body().begin(),
                                            CS->body().end());
        for (size_t I = 0; I < Stmts.size(); ++I) {
          // Case A: if (!helper(..., errp)) { error_setg(errp, ...); }
          if (const auto *IFS = dyn_cast<IfStmt>(Stmts[I])) {
            const Expr *C = stripCasts(IFS->getCond());
            const ValueDecl *ErrpVD = nullptr;
            const CallExpr *PopCE = nullptr;
            if (const auto *UO = dyn_cast_or_null<UnaryOperator>(C)) {
              if (UO->getOpcode() == UO_LNot)
                PopCE = matchErrpPopulatingCall(UO->getSubExpr(), ErrpVD);
            } else if (const auto *BO = dyn_cast_or_null<BinaryOperator>(C)) {
              if (BO->getOpcode() == BO_LT &&
                  intVal(BO->getRHS(), Ctx).value_or(1) == 0)
                PopCE = matchErrpPopulatingCall(BO->getLHS(), ErrpVD);
            }
            if (PopCE && ErrpVD) {
              if (const CallExpr *SecCE =
                      findSecondErrorSet(IFS->getThen(), ErrpVD)) {
                emitDoubleErrp(PopCE, SecCE, ErrpVD);
                continue;
              }
            }
          }

          // Case B: ret = helper(..., errp); if (ret < 0) { error_setg*(errp, ...); }
          const VarDecl *RetVD = nullptr;
          const Expr *RHS = nullptr;
          if (const auto *BO = dyn_cast<BinaryOperator>(Stmts[I])) {
            if (BO->getOpcode() == BO_Assign) {
              if (const auto *DRE =
                      dyn_cast_or_null<DeclRefExpr>(stripCasts(BO->getLHS())))
                RetVD = dyn_cast<VarDecl>(DRE->getDecl());
              RHS = BO->getRHS();
            }
          } else if (const auto *DS = dyn_cast<DeclStmt>(Stmts[I])) {
            if (DS->isSingleDecl()) {
              if (const auto *VD = dyn_cast<VarDecl>(DS->getSingleDecl())) {
                RetVD = VD;
                RHS = VD->getInit();
              }
            }
          }
          if (!RetVD || !RHS || I + 1 >= Stmts.size())
            continue;
          const ValueDecl *ErrpVD = nullptr;
          const CallExpr *PopCE = matchErrpPopulatingCall(RHS, ErrpVD);
          if (!PopCE || !ErrpVD)
            continue;
          if (const auto *NextIf = dyn_cast<IfStmt>(Stmts[I + 1])) {
            if (isFailureCondForVar(NextIf->getCond(), RetVD)) {
              if (const CallExpr *SecCE =
                      findSecondErrorSet(NextIf->getThen(), ErrpVD)) {
                emitDoubleErrp(PopCE, SecCE, ErrpVD);
              }
            }
          }
        }
        return true;
      }

      void emitDoubleErrp(const CallExpr *PopCE, const CallExpr *SecCE,
                          const ValueDecl *ErrpVD) const {
        SmallString<256> Msg;
        llvm::raw_svector_ostream OS(Msg);
        OS << "'" << CurrentFn->getName() << "' passes '" << ErrpVD->getName()
           << "' to '" << calleeName(PopCE)
           << "()', which already populates '*" << ErrpVD->getName()
           << "' on failure, and then calls '" << calleeName(SecCE)
           << "()' on the same '" << ErrpVD->getName()
           << "' (triggers assert(*errp == NULL))";
        Checker.emitDiag(BR, Ctx, CurrentFn, SecCE->getExprLoc(),
                         SecCE->getSourceRange(),
                         "Double error_setg on already-populated errp", Msg);
      }
    } V(*this, Ctx, SM, BR);
    V.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
  }

  // Rule D3: msix_uninit called before msix_vector_unuse.
  void checkRuleD3MsixTeardownOrder(const TranslationUnitDecl *TU,
                                    ASTContext &Ctx, BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();

    auto StmtCallsTarget = [](const Stmt *S, auto Pred, unsigned MaxDepth) {
      const CallExpr *HitCE = nullptr;
      auto Impl = [&](auto &Self, const Stmt *Cur,
                      llvm::DenseSet<const FunctionDecl *> &Vis,
                      unsigned Depth) -> void {
        if (!Cur || HitCE)
          return;
        if (const auto *CE = dyn_cast<CallExpr>(Cur)) {
          StringRef N = calleeName(CE);
          if (Pred(N)) {
            HitCE = CE;
            return;
          }
          if (Depth < MaxDepth) {
            if (const FunctionDecl *Callee = CE->getDirectCallee()) {
              if (const FunctionDecl *Def = Callee->getDefinition()) {
                if (Def->hasBody() && Def->getStorageClass() == SC_Static &&
                    Vis.insert(Def).second) {
                  Self(Self, Def->getBody(), Vis, Depth + 1);
                }
              }
            }
          }
        }
        for (const Stmt *Ch : Cur->children())
          if (Ch)
            Self(Self, Ch, Vis, Depth);
      };
      llvm::DenseSet<const FunctionDecl *> Vis;
      Impl(Impl, S, Vis, 0);
      return HitCE;
    };

    for (const Decl *D : TU->decls()) {
      const auto *FD = dyn_cast<FunctionDecl>(D);
      if (!FD || !FD->doesThisDeclarationHaveABody() || !FD->getIdentifier())
        continue;
      if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
        continue;
      const auto *Body = dyn_cast_or_null<CompoundStmt>(FD->getBody());
      if (!Body)
        continue;

      const CallExpr *SawMsixUninit = nullptr;
      for (const Stmt *St : Body->body()) {
        if (!SawMsixUninit) {
          SawMsixUninit = StmtCallsTarget(
              St,
              [](StringRef N) {
                return N == "msix_uninit" || N == "msix_uninit_exclusive_bar";
              },
              0);
          continue;
        }
        if (StmtCallsTarget(
                St, [](StringRef N) { return N == "msix_vector_unuse"; }, 1)) {
          SmallString<256> Msg;
          llvm::raw_svector_ostream OS(Msg);
          OS << "'" << FD->getName() << "' calls '" << calleeName(SawMsixUninit)
             << "()' before releasing vectors via 'msix_vector_unuse()', which "
                "aborts because msix_uninit clears msix_entries_nr to 0";
          emitDiag(BR, Ctx, FD, St->getBeginLoc(), St->getSourceRange(),
                   "msix_uninit called before msix_vector_unuse", Msg);
          break;
        }
      }
    }
  }

  // Rule D4: User-creatable device realize asserts QOM property/link field.
  void checkRuleD4UserCreatableRealizeAssert(
      ArrayRef<DeviceTypeSummary> Types, ASTContext &Ctx,
      BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();

    for (const DeviceTypeSummary &T : Types) {
      if (T.Abstract || T.ExplicitUserCreatableFalse || !T.RealizeFn ||
          !T.RealizeFn->hasBody())
        continue;

      // Determine whether this QOM type is user-creatable via -device:
      // TYPE_DEVICE ("device") and TYPE_PCI_DEVICE ("pci-device") default to
      // user_creatable = true; TYPE_SYS_BUS_DEVICE ("sys-bus-device") defaults
      // to false unless explicitly enabled.
      bool DefaultUserCreatable =
          T.ParentName == "device" || T.ParentName == "pci-device" ||
          T.ParentName == "virtio-device" || T.ParentName == "usb-device";
      if (!DefaultUserCreatable && !T.ExplicitUserCreatableTrue)
        continue;

      const auto *Body = dyn_cast_or_null<CompoundStmt>(T.RealizeFn->getBody());
      if (!Body)
        continue;

      llvm::DenseSet<const FieldDecl *> AssignedBefore;
      if (T.InstanceInitFn && T.InstanceInitFn->hasBody()) {
        class InitAssignScan : public DynamicRecursiveASTVisitor {
        public:
          llvm::DenseSet<const FieldDecl *> &Set;
          explicit InitAssignScan(llvm::DenseSet<const FieldDecl *> &S)
              : Set(S) {}
          bool VisitBinaryOperator(BinaryOperator *BO) override {
            if (BO->getOpcode() == BO_Assign)
              if (const auto *ME =
                      dyn_cast_or_null<MemberExpr>(stripCasts(BO->getLHS())))
                if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
                  Set.insert(FD->getCanonicalDecl());
            return true;
          }
        } IAS(AssignedBefore);
        IAS.TraverseStmt(T.InstanceInitFn->getBody());
      }

      for (const Stmt *St : Body->body()) {
        // Check if St checks or assigns fields before any assert:
        if (const auto *IFS = dyn_cast<IfStmt>(St)) {
          class CheckedScan : public DynamicRecursiveASTVisitor {
          public:
            llvm::DenseSet<const FieldDecl *> &Set;
            explicit CheckedScan(llvm::DenseSet<const FieldDecl *> &S)
                : Set(S) {}
            bool VisitMemberExpr(MemberExpr *ME) override {
              if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
                Set.insert(FD->getCanonicalDecl());
              return true;
            }
          } CS(AssignedBefore);
          CS.TraverseStmt(const_cast<Expr *>(IFS->getCond()));
        }

        // Match top-level assert(s->prop_field) / g_assert(s->prop_field) /
        // g_assert_nonnull(s->prop_field) via macro or __assert_fail branch!
        SourceLocation Begin = St->getBeginLoc();
        bool IsAssertMacro = false;
        if (Begin.isMacroID()) {
          StringRef MName =
              Lexer::getImmediateMacroName(Begin, SM, Ctx.getLangOpts());
          StringRef TopMName = Lexer::getImmediateMacroName(
              SM.getImmediateExpansionRange(Begin).getBegin(), SM,
              Ctx.getLangOpts());
          if (MName.contains_insensitive("assert") ||
              TopMName.contains_insensitive("assert"))
            IsAssertMacro = true;
        }
        // Also recognize direct calls to __assert_fail / g_assertion_message*
        class AssertTargetFinder : public DynamicRecursiveASTVisitor {
        public:
          bool SawAbortCall = false;
          llvm::SmallPtrSet<const FieldDecl *, 4> CheckedPtrFields;

          bool VisitCallExpr(CallExpr *CE) override {
            StringRef N = calleeName(CE);
            if (N.contains("assert") || N == "abort")
              SawAbortCall = true;
            return true;
          }
          bool VisitMemberExpr(MemberExpr *ME) override {
            if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
              if (FD->getType()->isPointerType()) {
                CheckedPtrFields.insert(FD->getCanonicalDecl());
              }
            }
            return true;
          }
        } ATF;
        ATF.TraverseStmt(const_cast<Stmt *>(St));

        if ((IsAssertMacro || ATF.SawAbortCall) &&
            ATF.CheckedPtrFields.size() == 1) {
          const FieldDecl *TargetFD = *ATF.CheckedPtrFields.begin();
          if (!AssignedBefore.contains(TargetFD) &&
              T.PropFields.contains(TargetFD)) {
            SmallString<256> Msg;
            llvm::raw_svector_ostream OS(Msg);
            OS << "user-creatable device '" << T.Name << "' realize '"
               << T.RealizeFn->getName()
               << "' asserts unset QOM property/link field '"
               << TargetFD->getName()
               << "' instead of reporting an error via errp (or setting "
                  "dc->user_creatable = false)";
            emitDiag(BR, Ctx, T.RealizeFn, SM.getExpansionLoc(Begin),
                     SourceRange(SM.getExpansionLoc(Begin)),
                     "User-creatable realize asserts QOM link/property", Msg);
            break;
          }
        }

        // Record pointer assignments in St for subsequent statements.
        class StmtAssignScan : public DynamicRecursiveASTVisitor {
        public:
          llvm::DenseSet<const FieldDecl *> &Set;
          explicit StmtAssignScan(llvm::DenseSet<const FieldDecl *> &S)
              : Set(S) {}
          bool VisitBinaryOperator(BinaryOperator *BO) override {
            if (BO->getOpcode() == BO_Assign)
              if (const auto *ME =
                      dyn_cast_or_null<MemberExpr>(stripCasts(BO->getLHS())))
                if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
                  Set.insert(FD->getCanonicalDecl());
            return true;
          }
        } SAS(AssignedBefore);
        SAS.TraverseStmt(const_cast<Stmt *>(St));
      }
    }
  }

  // Rule D5: realize(..., Error **errp) calls void *_realize(..., NULL),
  // silently dropping sub-realize failure and leaving device half-initialized.
  void checkRuleD5DroppedSubRealizeErrp(
      const TranslationUnitDecl *TU, ArrayRef<DeviceTypeSummary> Types,
      ASTContext &Ctx, BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();
    llvm::DenseSet<const FunctionDecl *> RealizeFns;
    for (const DeviceTypeSummary &T : Types)
      if (T.RealizeFn && T.RealizeFn->hasBody())
        RealizeFns.insert(T.RealizeFn);
    for (const Decl *D : TU->decls()) {
      const auto *FD = dyn_cast<FunctionDecl>(D);
      if (!FD || !FD->doesThisDeclarationHaveABody() || !FD->getIdentifier())
        continue;
      if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
        continue;
      if (FD->getName().ends_with("_realize"))
        RealizeFns.insert(FD);
    }

    for (const FunctionDecl *RFn : RealizeFns) {
      if (RFn->getNumParams() < 2)
        continue;
      const ParmVarDecl *ErrpP = RFn->getParamDecl(RFn->getNumParams() - 1);
      if (!isErrorPointerPointerType(ErrpP->getType()))
        continue;

      class SubRealizeNullScanner : public DynamicRecursiveASTVisitor {
      public:
        const QEMUDeviceLifecycleChecker &Checker;
        const FunctionDecl *RFn;
        const ParmVarDecl *ErrpP;
        ASTContext &Ctx;
        BugReporter &BR;

        SubRealizeNullScanner(const QEMUDeviceLifecycleChecker &Checker,
                              const FunctionDecl *RFn, const ParmVarDecl *ErrpP,
                              ASTContext &Ctx, BugReporter &BR)
            : Checker(Checker), RFn(RFn), ErrpP(ErrpP), Ctx(Ctx), BR(BR) {}

        bool VisitCallExpr(CallExpr *CE) override {
          const FunctionDecl *Callee = CE->getDirectCallee();
          if (!Callee || !Callee->getIdentifier() ||
              !Callee->getReturnType()->isVoidType() ||
              CE->getNumArgs() == 0 ||
              Callee->getNumParams() != CE->getNumArgs())
            return true;
          StringRef CName = Callee->getName();
          if (!CName.ends_with("_realize"))
            return true;
          unsigned LastIdx = CE->getNumArgs() - 1;
          if (!isErrorPointerPointerType(
                  Callee->getParamDecl(LastIdx)->getType()))
            return true;
          const Expr *LastArg = CE->getArg(LastIdx);
          if (!isNull(LastArg, Ctx))
            return true;

          SmallString<256> Msg;
          llvm::raw_svector_ostream OS(Msg);
          OS << "realize function '" << RFn->getName()
             << "' passes NULL instead of '" << ErrpP->getName() << "' to '"
             << CName
             << "()', silently swallowing sub-realize errors and leaving the "
                "device partially initialized";
          Checker.emitDiag(BR, Ctx, RFn, CE->getExprLoc(), CE->getSourceRange(),
                           "Dropped errp in sub-realize call", Msg);
          return true;
        }
      } Sc(*this, RFn, ErrpP, Ctx, BR);
      Sc.TraverseStmt(RFn->getBody());
    }
  }

public:
  void checkASTDecl(const TranslationUnitDecl *TU, AnalysisManager &Mgr,
                    BugReporter &BR) const {
    ASTContext &Ctx = Mgr.getASTContext();
    llvm::DenseSet<const FieldDecl *> ReqVMSPtrs =
        collectUnconditionalVMSPointerFields(TU, Ctx);
    SmallVector<DeviceTypeSummary, 8> Types = collectDeviceTypes(TU, Ctx);

    checkRuleD1SilentRealizeReturn(TU, ReqVMSPtrs, Types, Ctx, BR);
    checkRuleD2DoubleErrpSet(TU, Ctx, BR);
    checkRuleD3MsixTeardownOrder(TU, Ctx, BR);
    checkRuleD4UserCreatableRealizeAssert(Types, Ctx, BR);
    checkRuleD5DroppedSubRealizeErrp(TU, Types, Ctx, BR);
  }
};

} // namespace

void ento::registerQEMUDeviceLifecycleChecker(CheckerManager &Mgr) {
  Mgr.registerChecker<QEMUDeviceLifecycleChecker>();
}

bool ento::shouldRegisterQEMUDeviceLifecycleChecker(const CheckerManager &Mgr) {
  return true;
}

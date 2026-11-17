//===- QEMUMigrationLifecycleChecker.cpp -------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// AST-level checker (alpha.qemu.MigrationLifecycle) targeting QEMU migration
// lifecycle mismatches where valid input crashes QEMU on save or load:
//
//   1. Conditional VMState pointer field: a VMS_POINTER field (such as
//      VMSTATE_PTIMER, VMSTATE_TIMER_PTR, VMSTATE_STRUCT_POINTER) whose struct
//      member is allocated in realize/init only under a condition, with no
//      matching field_exists or subsection .needed callback.
//   2. Partial struct-array realization: a fixed-count VMSTATE_STRUCT_ARRAY
//      saving N sub-objects when realize loops only to a smaller or runtime
//      count (< N), plus subsection .needed callbacks that dereference a
//      conditionally allocated pointer field without a NULL check.
//   3. Sub-page RAM pointer registration: memory_region_init_ram_ptr or
//      memory_region_init_ram_device_ptr backed by a sub-page heap/static
//      buffer rather than host-page-aligned memory, especially when registered
//      for migration via vmstate_register_ram.
//   4. Unconditional optional capability use in post_load: calls to MSI-X,
//      MSI, or PCIe capability APIs (e.g. msix_vector_use/unuse, msix_notify,
//      msi_notify) inside a post_load path not guarded by msix_present(),
//      msix_enabled(), msi_present(), msi_enabled(), or a device capability
//      flag.
//   5. Unsatisfiable VMSTATE_VALIDATE: a VMSTATE_VALIDATE callback enforcing a
//      strict unsigned bound (< state->count_field) without .needed guarding
//      count_field > 0, when a concrete CPU or device class leaves or sets
//      count_field == 0 (same-TU or cross-TU via ClassCountManifest).
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DynamicRecursiveASTVisitor.h"
#include "clang/AST/Expr.h"
#include "clang/AST/Stmt.h"
#include "clang/Basic/SourceManager.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugReporter.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugType.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/AnalysisManager.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/VirtualFileSystem.h"
#include "llvm/Support/raw_ostream.h"
#include <cstdint>
#include <optional>
#include <string>

using namespace clang;
using namespace ento;

namespace {

// QEMU VMStateFlags bit values from include/migration/vmstate.h.
static constexpr uint64_t VMS_POINTER = 0x002;
static constexpr uint64_t VMS_ARRAY = 0x004;
static constexpr uint64_t VMS_STRUCT = 0x008;
static constexpr uint64_t VMS_VARRAY = 0x010;
static constexpr uint64_t VMS_ARRAY_OF_POINTER = 0x040;
static constexpr uint64_t VMS_NO_STATE = 0x080;
static constexpr uint64_t VMS_VBUFFER = 0x100;
static constexpr uint64_t VMS_MUST_EXIST = 0x1000;
static constexpr uint64_t VMS_ALLOC = 0x2000;
static constexpr uint64_t VMS_END = 0x20000;

static const Expr *stripCastsAndConstants(const Expr *E) {
  if (!E)
    return nullptr;
  E = E->IgnoreParenImpCasts();
  while (const auto *CE = dyn_cast<ConstantExpr>(E))
    E = CE->getSubExpr()->IgnoreParenImpCasts();
  return E->IgnoreParenCasts();
}

static const InitListExpr *semanticInitList(const Expr *E) {
  E = stripCastsAndConstants(E);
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

static const Expr *fieldInitializer(const InitListExpr *ILE, StringRef Name) {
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

static const Expr *referencedInitializer(const Expr *E) {
  E = stripCastsAndConstants(E);
  if (!E)
    return nullptr;
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
      if (VD->hasInit())
        return VD->getInit();
  return E;
}

static const InitListExpr *arrayInitializer(const Expr *E) {
  E = referencedInitializer(E);
  E = stripCastsAndConstants(E);
  if (!E)
    return nullptr;
  if (const auto *CL = dyn_cast<CompoundLiteralExpr>(E))
    E = stripCastsAndConstants(CL->getInitializer());
  return semanticInitList(E);
}

static std::optional<int64_t> integerValue(const Expr *E,
                                           const ASTContext &Ctx) {
  if (!E || isa<ImplicitValueInitExpr>(E))
    return 0;
  if (std::optional<llvm::APSInt> V = E->getIntegerConstantExpr(Ctx))
    return V->getSExtValue();
  return std::nullopt;
}

static bool isNullExpr(const Expr *E, ASTContext &Ctx) {
  if (!E || isa<ImplicitValueInitExpr>(E))
    return true;
  return E->isNullPointerConstant(Ctx, Expr::NPC_ValueDependentIsNotNull) !=
         Expr::NPCK_NotNull;
}

static std::string stringLiteralValue(const Expr *E) {
  E = stripCastsAndConstants(E);
  if (!E)
    return "";
  if (const auto *SL = dyn_cast<StringLiteral>(E))
    return SL->getString().str();
  return "";
}

static const FunctionDecl *referencedFunction(const Expr *E) {
  E = stripCastsAndConstants(E);
  if (!E)
    return nullptr;
  if (const auto *UO = dyn_cast<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripCastsAndConstants(UO->getSubExpr());
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *FD = dyn_cast<FunctionDecl>(DRE->getDecl())) {
      if (const FunctionDecl *Def = FD->getDefinition())
        return Def;
      return FD->getCanonicalDecl();
    }
  return nullptr;
}

static const VarDecl *referencedVarDecl(const Expr *E) {
  E = stripCastsAndConstants(E);
  if (!E)
    return nullptr;
  if (const auto *UO = dyn_cast<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripCastsAndConstants(UO->getSubExpr());
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl())) {
      if (const VarDecl *Def = VD->getDefinition())
        return Def;
      return VD->getCanonicalDecl();
    }
  return nullptr;
}

struct OffsetTarget {
  const RecordDecl *OwnerRecord = nullptr;
  const FieldDecl *DirectField = nullptr;
};

static OffsetTarget extractOffsetTarget(const Expr *E) {
  OffsetTarget Result;
  if (!E)
    return Result;

  class OffsetFinder : public DynamicRecursiveASTVisitor {
  public:
    OffsetTarget Found;
    unsigned Count = 0;
    bool Invalid = false;

    bool VisitOffsetOfExpr(OffsetOfExpr *OOE) override {
      ++Count;
      if (OOE->getNumComponents() != 1) {
        Invalid = true;
        return true;
      }
      const OffsetOfNode &Comp = OOE->getComponent(0);
      if (Comp.getKind() != OffsetOfNode::Field || !Comp.getField()) {
        Invalid = true;
        return true;
      }
      const FieldDecl *FD = Comp.getField()->getCanonicalDecl();
      const RecordDecl *RD =
          FD->getParent() ? cast<RecordDecl>(FD->getParent()->getCanonicalDecl())
                          : nullptr;
      if (!RD) {
        Invalid = true;
        return true;
      }
      if (Found.DirectField && Found.DirectField != FD)
        Invalid = true;
      Found.OwnerRecord = RD;
      Found.DirectField = FD;
      return true;
    }
  } Finder;

  Finder.TraverseStmt(const_cast<Expr *>(E));
  if (Finder.Invalid || Finder.Count == 0)
    return {};
  return Finder.Found;
}

static StringRef calleeName(const CallExpr *CE) {
  if (!CE)
    return "";
  if (const FunctionDecl *FD = CE->getDirectCallee())
    if (FD->getIdentifier())
      return FD->getName();
  return "";
}

//===----------------------------------------------------------------------===//
// TU-wide QEMU lifecycle & VMState index
//===----------------------------------------------------------------------===//

struct VMSDInfo {
  const VarDecl *Decl = nullptr;
  std::string Name;
  int64_t VersionId = 0;
  bool Unmigratable = false;
  bool HasNeeded = false;
  const FunctionDecl *NeededFn = nullptr;
  const FunctionDecl *PostLoadFn = nullptr;
  const InitListExpr *FieldsList = nullptr;
  bool IsSubsection = false;
};

struct LifecycleIndex {
  llvm::DenseSet<const FunctionDecl *> RealizeFns;
  llvm::DenseSet<const FunctionDecl *> InitFns;
  llvm::SmallVector<VMSDInfo, 16> VMSDs;
  llvm::DenseMap<const VarDecl *, unsigned> VMSDByDecl;
};

static bool nameEndsWithAny(StringRef Name,
                            std::initializer_list<StringRef> Suffixes) {
  for (StringRef S : Suffixes)
    if (Name.ends_with(S))
      return true;
  return false;
}

static LifecycleIndex buildLifecycleIndex(const TranslationUnitDecl *TU,
                                          ASTContext &Ctx) {
  LifecycleIndex Idx;
  SourceManager &SM = Ctx.getSourceManager();

  llvm::DenseSet<const VarDecl *> SubsectionDecls;

  class IndexBuilder : public DynamicRecursiveASTVisitor {
  public:
    ASTContext &Ctx;
    SourceManager &SM;
    LifecycleIndex &Idx;
    llvm::DenseSet<const VarDecl *> &SubsectionDecls;

    IndexBuilder(ASTContext &Ctx, SourceManager &SM, LifecycleIndex &Idx,
                 llvm::DenseSet<const VarDecl *> &SubsectionDecls)
        : Ctx(Ctx), SM(SM), Idx(Idx), SubsectionDecls(SubsectionDecls) {}

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() != BO_Assign)
        return true;
      const auto *ME = dyn_cast<MemberExpr>(stripCastsAndConstants(BO->getLHS()));
      if (!ME || !ME->getMemberDecl())
        return true;
      StringRef MName = ME->getMemberDecl()->getName();
      if (MName == "realize") {
        if (const FunctionDecl *FD = referencedFunction(BO->getRHS()))
          if (FD->hasBody())
            Idx.RealizeFns.insert(FD);
      } else if (MName == "instance_init") {
        if (const FunctionDecl *FD = referencedFunction(BO->getRHS()))
          if (FD->hasBody())
            Idx.InitFns.insert(FD);
      }
      return true;
    }

    bool VisitInitListExpr(InitListExpr *ILE) override {
      const InitListExpr *Sem = semanticInitList(ILE);
      if (!Sem)
        return true;
      const RecordDecl *RD = Sem->getType()->getAsRecordDecl();
      if (isRecordNamed(RD, "TypeInfo")) {
        if (const FunctionDecl *FD =
                referencedFunction(fieldInitializer(Sem, "instance_init")))
          if (FD->hasBody())
            Idx.InitFns.insert(FD);
      }
      return true;
    }

    bool VisitFunctionDecl(FunctionDecl *FD) override {
      if (!FD->doesThisDeclarationHaveABody() || !FD->getIdentifier())
        return true;
      if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
        return true;
      StringRef Name = FD->getName();
      if (nameEndsWithAny(Name, {"_realize", "_pci_realize", "_common_realize"}))
        Idx.RealizeFns.insert(FD);
      else if (nameEndsWithAny(Name, {"_init", "_initfn", "_instance_init"}))
        Idx.InitFns.insert(FD);
      return true;
    }

    bool VisitVarDecl(VarDecl *VD) override {
      if (!VD->hasInit())
        return true;
      const RecordDecl *RD = VD->getType()->getAsRecordDecl();
      if (!isRecordNamed(RD, "VMStateDescription"))
        return true;
      const InitListExpr *ILE = semanticInitList(VD->getInit());
      if (!ILE)
        return true;

      // Record subsection targets regardless of file so subsections are marked.
      if (const InitListExpr *Subs =
              arrayInitializer(fieldInitializer(ILE, "subsections"))) {
        for (const Expr *Elem : Subs->inits()) {
          if (const VarDecl *SubVD = referencedVarDecl(Elem))
            SubsectionDecls.insert(SubVD->getCanonicalDecl());
        }
      }

      if (!SM.isInMainFile(SM.getExpansionLoc(VD->getLocation())))
        return true;

      VMSDInfo Info;
      Info.Decl = VD->getCanonicalDecl();
      Info.Name = stringLiteralValue(fieldInitializer(ILE, "name"));
      if (Info.Name.empty() && VD->getIdentifier())
        Info.Name = VD->getName().str();
      Info.VersionId =
          integerValue(fieldInitializer(ILE, "version_id"), Ctx).value_or(0);
      Info.Unmigratable =
          integerValue(fieldInitializer(ILE, "unmigratable"), Ctx).value_or(0) !=
          0;
      const Expr *NeededE = fieldInitializer(ILE, "needed");
      Info.HasNeeded = !isNullExpr(NeededE, Ctx);
      Info.NeededFn = referencedFunction(NeededE);
      Info.PostLoadFn = referencedFunction(fieldInitializer(ILE, "post_load"));
      Info.FieldsList = arrayInitializer(fieldInitializer(ILE, "fields"));

      Idx.VMSDByDecl[Info.Decl] = Idx.VMSDs.size();
      Idx.VMSDs.push_back(Info);
      return true;
    }
  } Builder(Ctx, SM, Idx, SubsectionDecls);

  Builder.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
  for (VMSDInfo &Info : Idx.VMSDs) {
    if (SubsectionDecls.contains(Info.Decl))
      Info.IsSubsection = true;
  }
  return Idx;
}

//===----------------------------------------------------------------------===//
// Rule 1: Conditional pointer allocation in realize/init
//===----------------------------------------------------------------------===//

static bool functionTouchesRecord(const FunctionDecl *FD,
                                  const RecordDecl *TargetRD) {
  if (!FD || !FD->hasBody() || !TargetRD)
    return false;
  const RecordDecl *CanonRD = cast<RecordDecl>(TargetRD->getCanonicalDecl());

  for (const ParmVarDecl *PVD : FD->parameters()) {
    QualType PT = PVD->getType();
    if (PT->isPointerType())
      if (const RecordDecl *PRD = PT->getPointeeType()->getAsRecordDecl())
        if (PRD->getCanonicalDecl() == CanonRD)
          return true;
  }

  class RecordTouchVisitor : public DynamicRecursiveASTVisitor {
  public:
    const RecordDecl *CanonRD;
    bool Found = false;
    explicit RecordTouchVisitor(const RecordDecl *RD) : CanonRD(RD) {}

    bool VisitVarDecl(VarDecl *VD) override {
      QualType T = VD->getType();
      if (T->isPointerType())
        if (const RecordDecl *RD = T->getPointeeType()->getAsRecordDecl())
          if (RD->getCanonicalDecl() == CanonRD) {
            Found = true;
            return false;
          }
      return true;
    }

    bool VisitMemberExpr(MemberExpr *ME) override {
      if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
        if (FD->getParent() && FD->getParent()->getCanonicalDecl() == CanonRD) {
          Found = true;
          return false;
        }
      return true;
    }
  } V(CanonRD);

  V.TraverseStmt(FD->getBody());
  return V.Found;
}

struct PathAssignSummary {
  bool DefinitelyAssigned = false;
  bool DefinitelyExits = false;
  bool SawNonNullWrite = false;
  SourceLocation FirstWriteLoc;
};

static bool isErrorOrAbortCall(const CallExpr *CE) {
  if (!CE)
    return false;
  if (const FunctionDecl *FD = CE->getDirectCallee()) {
    if (FD->isNoReturn())
      return true;
    if (FD->getIdentifier()) {
      StringRef N = FD->getName();
      if (N == "abort" || N == "g_abort" || N == "g_assertion_message_expr" ||
          N == "exit" || N == "_exit")
        return true;
    }
  }
  return false;
}

static bool exprAssignsFieldNonNull(const Expr *E, const FieldDecl *TargetFD,
                                    ASTContext &Ctx, SourceLocation &OutLoc);

static PathAssignSummary analyzeStmtForFieldAssign(
    const Stmt *S, const FieldDecl *TargetFD, ASTContext &Ctx,
    unsigned HelperDepth, llvm::DenseSet<const FunctionDecl *> &VisitedHelpers);

static bool callUnconditionallyAssignsField(
    const CallExpr *CE, const FieldDecl *TargetFD, ASTContext &Ctx,
    unsigned HelperDepth, llvm::DenseSet<const FunctionDecl *> &VisitedHelpers,
    SourceLocation &OutLoc) {
  if (!CE || HelperDepth >= 2)
    return false;
  const FunctionDecl *Callee = CE->getDirectCallee();
  if (!Callee)
    return false;
  const FunctionDecl *Def = Callee->getDefinition();
  if (!Def || !Def->hasBody() || VisitedHelpers.contains(Def))
    return false;

  // Also check if &obj->field is passed directly as an out-pointer to an init call.
  for (const Expr *Arg : CE->arguments()) {
    const Expr *SArg = stripCastsAndConstants(Arg);
    if (const auto *UO = dyn_cast_or_null<UnaryOperator>(SArg)) {
      if (UO->getOpcode() == UO_AddrOf) {
        if (const auto *ME = dyn_cast_or_null<MemberExpr>(
                stripCastsAndConstants(UO->getSubExpr()))) {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
            if (FD->getCanonicalDecl() == TargetFD) {
              OutLoc = CE->getExprLoc();
              return true;
            }
          }
        }
      }
    }
  }

  VisitedHelpers.insert(Def);
  PathAssignSummary Sub = analyzeStmtForFieldAssign(
      Def->getBody(), TargetFD, Ctx, HelperDepth + 1, VisitedHelpers);
  VisitedHelpers.erase(Def);
  if (Sub.SawNonNullWrite && OutLoc.isInvalid())
    OutLoc = Sub.FirstWriteLoc;
  return Sub.DefinitelyAssigned && Sub.SawNonNullWrite;
}

static bool exprContainsNonNullWriteToField(
    const Stmt *S, const FieldDecl *TargetFD, ASTContext &Ctx,
    unsigned HelperDepth, llvm::DenseSet<const FunctionDecl *> &VisitedHelpers,
    SourceLocation &OutLoc) {
  if (!S)
    return false;

  class WriteScanner : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *TargetFD;
    ASTContext &Ctx;
    unsigned HelperDepth;
    llvm::DenseSet<const FunctionDecl *> &VisitedHelpers;
    bool Found = false;
    SourceLocation Loc;

    WriteScanner(const FieldDecl *TargetFD, ASTContext &Ctx,
                 unsigned HelperDepth,
                 llvm::DenseSet<const FunctionDecl *> &VisitedHelpers)
        : TargetFD(TargetFD), Ctx(Ctx), HelperDepth(HelperDepth),
          VisitedHelpers(VisitedHelpers) {}

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() == BO_Assign) {
        if (const auto *ME = dyn_cast_or_null<MemberExpr>(
                stripCastsAndConstants(BO->getLHS()))) {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
            if (FD->getCanonicalDecl() == TargetFD &&
                !isNullExpr(BO->getRHS(), Ctx)) {
              Found = true;
              if (Loc.isInvalid())
                Loc = BO->getExprLoc();
            }
          }
        }
      }
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      // Check &s->field out-param or helper body containing write.
      for (const Expr *Arg : CE->arguments()) {
        const Expr *SArg = stripCastsAndConstants(Arg);
        if (const auto *UO = dyn_cast_or_null<UnaryOperator>(SArg)) {
          if (UO->getOpcode() == UO_AddrOf) {
            if (const auto *ME = dyn_cast_or_null<MemberExpr>(
                    stripCastsAndConstants(UO->getSubExpr()))) {
              if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
                if (FD->getCanonicalDecl() == TargetFD) {
                  Found = true;
                  if (Loc.isInvalid())
                    Loc = CE->getExprLoc();
                }
              }
            }
          }
        }
      }
      if (HelperDepth < 2) {
        if (const FunctionDecl *Callee = CE->getDirectCallee()) {
          if (const FunctionDecl *Def = Callee->getDefinition()) {
            if (Def->hasBody() && !VisitedHelpers.contains(Def)) {
              VisitedHelpers.insert(Def);
              SourceLocation SubLoc;
              if (exprContainsNonNullWriteToField(Def->getBody(), TargetFD, Ctx,
                                                  HelperDepth + 1,
                                                  VisitedHelpers, SubLoc)) {
                Found = true;
                if (Loc.isInvalid())
                  Loc = SubLoc.isValid() ? SubLoc : CE->getExprLoc();
              }
              VisitedHelpers.erase(Def);
            }
          }
        }
      }
      return true;
    }
  } Scanner(TargetFD, Ctx, HelperDepth, VisitedHelpers);

  Scanner.TraverseStmt(const_cast<Stmt *>(S));
  if (Scanner.Found && OutLoc.isInvalid())
    OutLoc = Scanner.Loc;
  return Scanner.Found;
}

static bool exprAssignsFieldNonNull(const Expr *E, const FieldDecl *TargetFD,
                                    ASTContext &Ctx, SourceLocation &OutLoc) {
  E = stripCastsAndConstants(E);
  if (!E)
    return false;
  if (const auto *BO = dyn_cast<BinaryOperator>(E)) {
    if (BO->getOpcode() == BO_Assign) {
      if (const auto *ME =
              dyn_cast_or_null<MemberExpr>(stripCastsAndConstants(BO->getLHS())))
        if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
          if (FD->getCanonicalDecl() == TargetFD &&
              !isNullExpr(BO->getRHS(), Ctx)) {
            OutLoc = BO->getExprLoc();
            return true;
          }
    }
  }
  return false;
}

static PathAssignSummary analyzeStmtForFieldAssign(
    const Stmt *S, const FieldDecl *TargetFD, ASTContext &Ctx,
    unsigned HelperDepth, llvm::DenseSet<const FunctionDecl *> &VisitedHelpers) {
  PathAssignSummary Res;
  if (!S)
    return Res;

  if (const auto *CS = dyn_cast<CompoundStmt>(S)) {
    for (const Stmt *Child : CS->body()) {
      PathAssignSummary CRes = analyzeStmtForFieldAssign(
          Child, TargetFD, Ctx, HelperDepth, VisitedHelpers);
      if (CRes.SawNonNullWrite) {
        Res.SawNonNullWrite = true;
        if (Res.FirstWriteLoc.isInvalid())
          Res.FirstWriteLoc = CRes.FirstWriteLoc;
      }
      if (CRes.DefinitelyAssigned)
        Res.DefinitelyAssigned = true;
      if (CRes.DefinitelyExits) {
        Res.DefinitelyExits = true;
        break;
      }
    }
    return Res;
  }

  if (isa<ReturnStmt>(S) || isa<GotoStmt>(S)) {
    // Early return/goto inside a branch leaves the function (e.g. error_setg + return).
    Res.DefinitelyExits = true;
    return Res;
  }

  if (const auto *ES = dyn_cast<Expr>(S)) {
    SourceLocation WLoc;
    if (exprAssignsFieldNonNull(ES, TargetFD, Ctx, WLoc)) {
      Res.DefinitelyAssigned = true;
      Res.SawNonNullWrite = true;
      Res.FirstWriteLoc = WLoc;
      return Res;
    }
    if (const auto *CE = dyn_cast<CallExpr>(stripCastsAndConstants(ES))) {
      if (isErrorOrAbortCall(CE)) {
        Res.DefinitelyExits = true;
        return Res;
      }
      if (callUnconditionallyAssignsField(CE, TargetFD, Ctx, HelperDepth,
                                          VisitedHelpers, WLoc)) {
        Res.DefinitelyAssigned = true;
        Res.SawNonNullWrite = true;
        Res.FirstWriteLoc = WLoc;
        return Res;
      }
    }
    if (exprContainsNonNullWriteToField(ES, TargetFD, Ctx, HelperDepth,
                                        VisitedHelpers, WLoc)) {
      Res.SawNonNullWrite = true;
      Res.FirstWriteLoc = WLoc;
    }
    return Res;
  }

  if (const auto *IFS = dyn_cast<IfStmt>(S)) {
    PathAssignSummary ThenR = analyzeStmtForFieldAssign(
        IFS->getThen(), TargetFD, Ctx, HelperDepth, VisitedHelpers);
    PathAssignSummary ElseR =
        IFS->getElse()
            ? analyzeStmtForFieldAssign(IFS->getElse(), TargetFD, Ctx,
                                        HelperDepth, VisitedHelpers)
            : PathAssignSummary{};

    Res.SawNonNullWrite = ThenR.SawNonNullWrite || ElseR.SawNonNullWrite;
    Res.FirstWriteLoc =
        ThenR.FirstWriteLoc.isValid() ? ThenR.FirstWriteLoc : ElseR.FirstWriteLoc;
    if (ThenR.DefinitelyExits && ElseR.DefinitelyExits) {
      Res.DefinitelyExits = true;
    } else if ((ThenR.DefinitelyAssigned || ThenR.DefinitelyExits) &&
               (ElseR.DefinitelyAssigned || ElseR.DefinitelyExits)) {
      Res.DefinitelyAssigned = true;
    }
    return Res;
  }

  // Element-initialization for-loops in realize/init unconditionally allocate
  // the pointer field for every realized element (partial array bounds are
  // checked separately by Rule 2).
  if (const auto *FS = dyn_cast<ForStmt>(S)) {
    PathAssignSummary BodyR = analyzeStmtForFieldAssign(
        FS->getBody(), TargetFD, Ctx, HelperDepth, VisitedHelpers);
    if (BodyR.DefinitelyAssigned && BodyR.SawNonNullWrite) {
      Res.DefinitelyAssigned = true;
      Res.SawNonNullWrite = true;
      Res.FirstWriteLoc = BodyR.FirstWriteLoc;
      return Res;
    }
  }

  // Other loops, switches, etc.: scan if any write exists inside.
  SourceLocation WLoc;
  if (exprContainsNonNullWriteToField(S, TargetFD, Ctx, HelperDepth,
                                      VisitedHelpers, WLoc)) {
    Res.SawNonNullWrite = true;
    Res.FirstWriteLoc = WLoc;
  }
  return Res;
}

//===----------------------------------------------------------------------===//
// Rule 2: VMState fixed struct-array vs smaller/runtime loop in realize
//===----------------------------------------------------------------------===//

static std::optional<int64_t> resolveLoopUpperBoundConst(
    const Expr *Cond, const VarDecl *LoopVar, const FunctionDecl *EnclosingFn,
    ASTContext &Ctx) {
  Cond = stripCastsAndConstants(Cond);
  const auto *BO = dyn_cast_or_null<BinaryOperator>(Cond);
  if (!BO)
    return std::nullopt;
  BinaryOperatorKind Op = BO->getOpcode();
  if (Op != BO_LT && Op != BO_LE && Op != BO_NE)
    return std::nullopt;

  const Expr *LHS = stripCastsAndConstants(BO->getLHS());
  const Expr *BoundExpr = stripCastsAndConstants(BO->getRHS());
  const auto *LDRE = dyn_cast_or_null<DeclRefExpr>(LHS);
  if (!LDRE || LDRE->getDecl()->getCanonicalDecl() != LoopVar->getCanonicalDecl())
    return std::nullopt;

  auto Adjust = [&](int64_t Val) -> int64_t {
    return Op == BO_LE ? Val + 1 : Val;
  };

  if (std::optional<int64_t> C = integerValue(BoundExpr, Ctx))
    return Adjust(*C);

  // If BoundExpr is a local variable initialized once and never mutated in Fn,
  // check its initializer.
  if (const auto *BDRE = dyn_cast_or_null<DeclRefExpr>(BoundExpr)) {
    if (const auto *BVD = dyn_cast<VarDecl>(BDRE->getDecl())) {
      if (BVD->hasLocalStorage() && BVD->hasInit()) {
        // Ensure BVD is not mutated in EnclosingFn.
        class MutationChecker : public DynamicRecursiveASTVisitor {
        public:
          const VarDecl *Target;
          bool Mutated = false;
          explicit MutationChecker(const VarDecl *V)
              : Target(V->getCanonicalDecl()) {}
          bool VisitBinaryOperator(BinaryOperator *B) override {
            if (B->isAssignmentOp())
              if (const auto *D = dyn_cast_or_null<DeclRefExpr>(
                      stripCastsAndConstants(B->getLHS())))
                if (D->getDecl()->getCanonicalDecl() == Target)
                  Mutated = true;
            return true;
          }
          bool VisitUnaryOperator(UnaryOperator *U) override {
            if (U->isIncrementDecrementOp())
              if (const auto *D = dyn_cast_or_null<DeclRefExpr>(
                      stripCastsAndConstants(U->getSubExpr())))
                if (D->getDecl()->getCanonicalDecl() == Target)
                  Mutated = true;
            return true;
          }
        } MC(BVD);
        MC.TraverseStmt(EnclosingFn->getBody());
        if (!MC.Mutated) {
          if (std::optional<int64_t> InitC = integerValue(BVD->getInit(), Ctx))
            return Adjust(*InitC);
        }
      }
    }
  }

  return std::nullopt;
}

static bool exprReferencesArrayFieldElement(
    const Stmt *Body, const FieldDecl *ArrField,
    llvm::DenseSet<const VarDecl *> &ElementAliases) {
  class ElemScanner : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *ArrField;
    llvm::DenseSet<const VarDecl *> &Aliases;
    bool RealizesElement = false;

    ElemScanner(const FieldDecl *ArrField,
                llvm::DenseSet<const VarDecl *> &Aliases)
        : ArrField(ArrField), Aliases(Aliases) {}

    bool isArrFieldExpr(const Expr *E) const {
      E = stripCastsAndConstants(E);
      if (!E)
        return false;
      if (const auto *UO = dyn_cast<UnaryOperator>(E))
        if (UO->getOpcode() == UO_AddrOf)
          E = stripCastsAndConstants(UO->getSubExpr());
      if (const auto *ASE = dyn_cast<ArraySubscriptExpr>(E))
        E = stripCastsAndConstants(ASE->getBase());
      else if (const auto *BO = dyn_cast<BinaryOperator>(E))
        if (BO->getOpcode() == BO_Add)
          E = stripCastsAndConstants(BO->getLHS());
      if (const auto *ME = dyn_cast_or_null<MemberExpr>(E))
        if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
          return FD->getCanonicalDecl() == ArrField;
      return false;
    }

    bool argTouchesElem(const Expr *Arg) const {
      Arg = stripCastsAndConstants(Arg);
      if (!Arg)
        return false;
      if (isArrFieldExpr(Arg))
        return true;
      // Unwrap QOM cast calls like DEVICE(s) or SYS_BUS_DEVICE(&pci->state[i])
      if (const auto *CE = dyn_cast<CallExpr>(Arg)) {
        for (const Expr *SubArg : CE->arguments())
          if (argTouchesElem(SubArg))
            return true;
      }
      if (const auto *DRE = dyn_cast<DeclRefExpr>(Arg))
        if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
          if (Aliases.contains(VD->getCanonicalDecl()))
            return true;
      return false;
    }

    bool VisitVarDecl(VarDecl *VD) override {
      if (VD->hasInit() && isArrFieldExpr(VD->getInit()))
        Aliases.insert(VD->getCanonicalDecl());
      return true;
    }

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() == BO_Assign) {
        if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(
                stripCastsAndConstants(BO->getLHS())))
          if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
            if (isArrFieldExpr(BO->getRHS()))
              Aliases.insert(VD->getCanonicalDecl());
      }
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      StringRef Name = calleeName(CE);
      bool IsRealizeOrInit =
          Name == "qdev_realize" || Name == "qdev_realize_and_unref" ||
          Name == "sysbus_realize" || Name == "sysbus_realize_and_unref" ||
          Name == "pci_realize_and_unref" || Name.ends_with("_realize");
      if (!IsRealizeOrInit)
        return true;
      for (const Expr *Arg : CE->arguments()) {
        if (argTouchesElem(Arg)) {
          RealizesElement = true;
          return true;
        }
      }
      return true;
    }
  };

  ElemScanner Sc(ArrField, ElementAliases);
  Sc.TraverseStmt(const_cast<Stmt *>(Body));
  return Sc.RealizesElement;
}

//===----------------------------------------------------------------------===//
// Rule 3: Sub-page memory_region_init_ram_ptr / _ram_device_ptr
//===----------------------------------------------------------------------===//

static bool exprUsesPageAlignOrPageSize(const Expr *E, SourceManager &SM) {
  if (!E)
    return false;
  // Macro check (HOST_PAGE_ALIGN, TARGET_PAGE_ALIGN, ROUND_UP with page_size)
  SourceLocation Loc = E->getBeginLoc();
  if (Loc.isMacroID()) {
    StringRef MacroName = Lexer::getImmediateMacroName(
        Loc, SM, LangOptions());
    if (MacroName.contains_insensitive("PAGE_ALIGN") ||
        MacroName.contains_insensitive("ALIGN_UP") ||
        MacroName.contains_insensitive("ROUND_UP"))
      return true;
  }

  class PageCallFinder : public DynamicRecursiveASTVisitor {
  public:
    bool Found = false;
    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if (N.contains("page_size") || N == "qemu_memalign" ||
          N == "qemu_anon_ram_alloc" || N == "mmap" ||
          N == "qemu_ram_mmap") {
        Found = true;
        return false;
      }
      return true;
    }
    bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
      if (DRE->getDecl() && DRE->getDecl()->getIdentifier()) {
        StringRef N = DRE->getDecl()->getName();
        if (N.contains_insensitive("page_size")) {
          Found = true;
          return false;
        }
      }
      return true;
    }
  } F;
  F.TraverseStmt(const_cast<Expr *>(E));
  return F.Found;
}

static bool backingPtrIsSubPageAlloc(const Expr *PtrExpr,
                                     const FunctionDecl *EnclosingFn,
                                     ASTContext &Ctx, SourceManager &SM,
                                     std::string &AllocDesc) {
  PtrExpr = stripCastsAndConstants(PtrExpr);
  if (!PtrExpr)
    return false;

  const VarDecl *PtrVD = nullptr;
  const FieldDecl *PtrFD = nullptr;
  if (const auto *DRE = dyn_cast<DeclRefExpr>(PtrExpr))
    PtrVD = dyn_cast<VarDecl>(DRE->getDecl());
  else if (const auto *ME = dyn_cast<MemberExpr>(PtrExpr))
    PtrFD = dyn_cast<FieldDecl>(ME->getMemberDecl());

  // Case A: static/local fixed-size array with sizeof < 4096 or not page-multiple
  if (PtrVD) {
    if (const auto *CAT = Ctx.getAsConstantArrayType(PtrVD->getType())) {
      uint64_t ElemBytes =
          Ctx.getTypeSizeInChars(CAT->getElementType()).getQuantity();
      uint64_t TotalBytes = CAT->getZExtSize() * ElemBytes;
      if (TotalBytes > 0 && (TotalBytes % 4096) != 0) {
        AllocDesc = "array '" + PtrVD->getNameAsString() + "' of " +
                    std::to_string(TotalBytes) + " bytes";
        return true;
      }
      return false;
    }
  }

  auto InspectAllocRHS = [&](const Expr *RHS) -> std::optional<bool> {
    RHS = stripCastsAndConstants(RHS);
    if (!RHS)
      return std::nullopt;
    if (exprUsesPageAlignOrPageSize(RHS, SM))
      return false; // Explicitly page-aligned!
    if (const auto *CE = dyn_cast<CallExpr>(RHS)) {
      StringRef Callee = calleeName(CE);
      if (Callee == "qemu_memalign" || Callee == "qemu_anon_ram_alloc" ||
          Callee == "mmap" || Callee == "qemu_ram_mmap")
        return false;
      if (Callee == "g_malloc" || Callee == "g_malloc0" ||
          Callee == "g_try_malloc" || Callee == "g_try_malloc0" ||
          Callee == "g_new" || Callee == "g_new0" || Callee == "malloc" ||
          Callee == "calloc") {
        AllocDesc = Callee.str() + "()";
        return true;
      }
    }
    return std::nullopt;
  };

  if (PtrVD && PtrVD->hasInit()) {
    if (std::optional<bool> R = InspectAllocRHS(PtrVD->getInit()))
      return *R;
  }

  if (EnclosingFn && EnclosingFn->hasBody()) {
    class AllocFinder : public DynamicRecursiveASTVisitor {
    public:
      const VarDecl *PtrVD;
      const FieldDecl *PtrFD;
      decltype(InspectAllocRHS) &Inspect;
      std::optional<bool> Result;

      AllocFinder(const VarDecl *VD, const FieldDecl *FD,
                  decltype(InspectAllocRHS) &Inspect)
          : PtrVD(VD ? VD->getCanonicalDecl() : nullptr),
            PtrFD(FD ? FD->getCanonicalDecl() : nullptr), Inspect(Inspect) {}

      bool VisitBinaryOperator(BinaryOperator *BO) override {
        if (BO->getOpcode() != BO_Assign)
          return true;
        const Expr *LHS = stripCastsAndConstants(BO->getLHS());
        if (PtrVD) {
          if (const auto *D = dyn_cast_or_null<DeclRefExpr>(LHS))
            if (D->getDecl()->getCanonicalDecl() == PtrVD)
              Result = Inspect(BO->getRHS());
        } else if (PtrFD) {
          if (const auto *M = dyn_cast_or_null<MemberExpr>(LHS))
            if (const auto *F = dyn_cast<FieldDecl>(M->getMemberDecl()))
              if (F->getCanonicalDecl() == PtrFD)
                Result = Inspect(BO->getRHS());
        }
        return true;
      }
    } AF(PtrVD, PtrFD, InspectAllocRHS);
    AF.TraverseStmt(EnclosingFn->getBody());
    if (AF.Result.has_value())
      return *AF.Result;
  }

  return false;
}

static bool functionCallsVmstateRegisterRam(const FunctionDecl *FD) {
  if (!FD || !FD->hasBody())
    return false;
  class RegFinder : public DynamicRecursiveASTVisitor {
  public:
    bool Found = false;
    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if (N == "vmstate_register_ram" || N == "vmstate_register_ram_global") {
        Found = true;
        return false;
      }
      return true;
    }
  } RF;
  RF.TraverseStmt(FD->getBody());
  return RF.Found;
}

//===----------------------------------------------------------------------===//
// Rule 4: Unconditional optional capability calls in post_load
//===----------------------------------------------------------------------===//

enum class CapKind { None, MSIX, MSI, PCIE };

static CapKind classifyCapabilityCall(StringRef Name) {
  if (Name == "msix_vector_use" || Name == "msix_vector_unuse" ||
      Name == "msix_notify" || Name == "msix_is_masked" ||
      Name == "msix_set_vector_notifiers" ||
      Name == "msix_unset_vector_notifiers" ||
      Name == "msix_unuse_all_vectors")
    return CapKind::MSIX;
  if (Name == "msi_notify" || Name == "msi_send_message" ||
      Name == "msi_is_masked")
    return CapKind::MSI;
  if (Name == "pcie_cap_deverr_post_load" ||
      Name == "pcie_cap_lnkctl_post_load" ||
      Name == "pcie_cap_slot_post_load")
    return CapKind::PCIE;
  return CapKind::None;
}

static bool exprIsCapabilityGuard(const Expr *Cond, CapKind Kind) {
  if (!Cond)
    return false;

  class GuardChecker : public DynamicRecursiveASTVisitor {
  public:
    CapKind Kind;
    bool Guarded = false;
    explicit GuardChecker(CapKind K) : Kind(K) {}

    static bool baseHasSubscript(const Expr *E) {
      while (E) {
        E = stripCastsAndConstants(E);
        if (!E)
          return false;
        if (isa<ArraySubscriptExpr>(E))
          return true;
        if (const auto *ME = dyn_cast<MemberExpr>(E)) {
          E = ME->getBase();
          continue;
        }
        break;
      }
      return false;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if (Kind == CapKind::MSIX &&
          (N == "msix_present" || N == "msix_enabled" ||
           N.contains_insensitive("has_feature"))) {
        Guarded = true;
        return false;
      }
      if (Kind == CapKind::MSI &&
          (N == "msi_present" || N == "msi_enabled" ||
           N.contains_insensitive("has_feature"))) {
        Guarded = true;
        return false;
      }
      if (Kind == CapKind::PCIE && N == "pci_is_express") {
        Guarded = true;
        return false;
      }
      return true;
    }

    bool VisitMemberExpr(MemberExpr *ME) override {
      if (!ME->getMemberDecl())
        return true;
      StringRef FName = ME->getMemberDecl()->getName();
      // Per-vector/interrupter array element flags (e.g. intr[i].msix_used) do
      // NOT prove the PCI device itself initialized MSI-X capability!
      if (baseHasSubscript(ME->getBase()))
        return true;

      if (Kind == CapKind::MSIX &&
          (FName == "msix_entries_nr" || FName == "msix_cap" ||
           FName == "msix_vector_use_notifier" || FName == "msix_used" ||
           FName == "msix_enabled" || FName == "msix")) {
        Guarded = true;
        return false;
      }
      if (Kind == CapKind::MSI &&
          (FName == "msi_cap" || FName == "msi_used" || FName == "msi")) {
        Guarded = true;
        return false;
      }
      if (Kind == CapKind::PCIE &&
          (FName == "exp_cap" || FName == "sriov_cap")) {
        Guarded = true;
        return false;
      }
      return true;
    }

    bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
      if (const auto *VD = dyn_cast_or_null<VarDecl>(DRE->getDecl())) {
        if (VD->hasLocalStorage() && VD->hasInit()) {
          if (exprIsCapabilityGuard(VD->getInit(), Kind)) {
            Guarded = true;
            return false;
          }
        }
      }
      return true;
    }
  } GC(Kind);

  GC.TraverseStmt(const_cast<Expr *>(Cond));
  return GC.Guarded;
}

static bool stmtDefinitelyReturns(const Stmt *S) {
  if (!S)
    return false;
  if (isa<ReturnStmt>(S))
    return true;
  if (const auto *CS = dyn_cast<CompoundStmt>(S)) {
    for (const Stmt *Child : CS->body())
      if (stmtDefinitelyReturns(Child))
        return true;
  }
  return false;
}

//===----------------------------------------------------------------------===//
// Rule 5: Unsatisfiable VMSTATE_VALIDATE against a zero class count
//===----------------------------------------------------------------------===//

static bool isGenericQOMBaseRecord(const RecordDecl *RD) {
  if (!RD)
    return true;
  for (StringRef N :
       {"Object", "ObjectClass", "DeviceState", "DeviceClass", "CPUState",
        "CPUClass", "SysBusDevice", "PCIDevice", "PCIEDevice", "Error",
        "ARMISARegisters", "CPUARMState"}) {
    if (isRecordNamed(RD, N))
      return true;
  }
  return false;
}

static std::string canonicalRecordKey(const RecordDecl *RD,
                                      const TranslationUnitDecl *TU) {
  if (!RD)
    return "";
  const RecordDecl *Canon = cast<RecordDecl>(RD->getCanonicalDecl());
  if (!Canon->getName().empty() && Canon->getName() != "ArchCPU")
    return Canon->getName().str();
  if (const TypedefNameDecl *AnonTD = Canon->getTypedefNameForAnonDecl())
    if (!AnonTD->getName().empty() && AnonTD->getName() != "ArchCPU")
      return AnonTD->getName().str();
  if (TU) {
    for (const Decl *D : TU->decls()) {
      const auto *TD = dyn_cast<TypedefNameDecl>(D);
      if (!TD || !TD->getIdentifier() || TD->getName() == "ArchCPU")
        continue;
      if (const RecordDecl *URD = TD->getUnderlyingType()->getAsRecordDecl()) {
        if (URD->getCanonicalDecl() == Canon)
          return TD->getName().str();
      }
    }
  }
  return Canon->getName().str();
}

static bool exprReferencesDecl(const Expr *E, const ValueDecl *Target) {
  if (!E || !Target)
    return false;
  const ValueDecl *Canon = cast<ValueDecl>(Target->getCanonicalDecl());
  class Finder : public DynamicRecursiveASTVisitor {
  public:
    const ValueDecl *Canon;
    bool Hit = false;
    explicit Finder(const ValueDecl *C) : Canon(C) {}
    bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
      if (DRE->getDecl() && DRE->getDecl()->getCanonicalDecl() == Canon) {
        Hit = true;
        return false;
      }
      return true;
    }
  } F(Canon);
  F.TraverseStmt(const_cast<Expr *>(E));
  return F.Hit;
}

static const RecordDecl *inferTargetStructForFn(const FunctionDecl *FD) {
  if (!FD || !FD->hasBody() || FD->getNumParams() == 0)
    return nullptr;
  const ParmVarDecl *P0 = FD->getParamDecl(0);
  if (P0->getType()->isPointerType()) {
    if (const RecordDecl *PRD =
            P0->getType()->getPointeeType()->getAsRecordDecl()) {
      if (!isGenericQOMBaseRecord(PRD))
        return cast<RecordDecl>(PRD->getCanonicalDecl());
    }
  }
  class LocalStateFinder : public DynamicRecursiveASTVisitor {
  public:
    const ParmVarDecl *P0;
    const RecordDecl *Found = nullptr;
    explicit LocalStateFinder(const ParmVarDecl *P0) : P0(P0) {}
    bool VisitVarDecl(VarDecl *VD) override {
      if (Found || !VD->hasInit() || !VD->getType()->isPointerType())
        return true;
      const RecordDecl *RD = VD->getType()->getPointeeType()->getAsRecordDecl();
      if (!RD || isGenericQOMBaseRecord(RD))
        return true;
      if (exprReferencesDecl(VD->getInit(), P0))
        Found = cast<RecordDecl>(RD->getCanonicalDecl());
      return true;
    }
  } LSF(P0);
  LSF.TraverseStmt(FD->getBody());
  return LSF.Found;
}

static bool isFeatureQueryCall(const CallExpr *CE, std::string &FeatName) {
  StringRef Callee = calleeName(CE);
  if (!(Callee == "arm_feature" || Callee == "has_feature" ||
        Callee.ends_with("_has_feature") || Callee.ends_with("_feature")) ||
      Callee.starts_with("set_") || Callee.starts_with("unset_") ||
      Callee.ends_with("_set_feature"))
    return false;
  if (CE->getNumArgs() < 2)
    return false;
  const Expr *Arg = stripCastsAndConstants(CE->getArg(CE->getNumArgs() - 1));
  if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(Arg)) {
    if (DRE->getDecl() && DRE->getDecl()->getIdentifier()) {
      FeatName = DRE->getDecl()->getName().str();
      return true;
    }
  }
  return false;
}

static bool isSetFeatureCall(const CallExpr *CE, std::string &FeatName) {
  StringRef Callee = calleeName(CE);
  if (!(Callee == "set_feature" || Callee.ends_with("_set_feature")))
    return false;
  if (CE->getNumArgs() < 2)
    return false;
  const Expr *Arg = stripCastsAndConstants(CE->getArg(CE->getNumArgs() - 1));
  if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(Arg)) {
    if (DRE->getDecl() && DRE->getDecl()->getIdentifier()) {
      FeatName = DRE->getDecl()->getName().str();
      return true;
    }
  }
  return false;
}

struct ClassInitFact {
  std::string StructKey;
  std::string ClassName;
  std::string InitFnName;
  llvm::StringSet<> Features;
  llvm::StringSet<> NonZeroFields;
  llvm::StringSet<> ZeroFields;
};

struct FeatureImplicationRule {
  std::string StructKey;
  llvm::SmallVector<std::string, 4> Required;
  llvm::SmallVector<std::string, 4> Excluded;
  std::string Implied;
};

static std::string joinSortedSet(const llvm::StringSet<> &S) {
  llvm::SmallVector<std::string, 8> Items;
  for (const auto &Entry : S)
    Items.push_back(Entry.getKey().str());
  llvm::sort(Items);
  std::string Out;
  for (size_t I = 0; I < Items.size(); ++I) {
    if (I > 0)
      Out.push_back(',');
    Out += Items[I];
  }
  return Out;
}

static std::string joinVec(ArrayRef<std::string> Items) {
  std::string Out;
  for (size_t I = 0; I < Items.size(); ++I) {
    if (I > 0)
      Out.push_back(',');
    Out += Items[I];
  }
  return Out;
}

static void splitCsvIntoSet(StringRef Csv, llvm::StringSet<> &Out) {
  if (Csv.empty() || Csv == "-")
    return;
  SmallVector<StringRef, 8> Parts;
  Csv.split(Parts, ',', -1, false);
  for (StringRef P : Parts)
    Out.insert(P.trim());
}

static void splitCsvIntoVec(StringRef Csv, SmallVectorImpl<std::string> &Out) {
  if (Csv.empty() || Csv == "-")
    return;
  SmallVector<StringRef, 8> Parts;
  Csv.split(Parts, ',', -1, false);
  for (StringRef P : Parts)
    Out.push_back(P.trim().str());
}

static void scanInitFnBodyForClassFact(
    const Stmt *S, const RecordDecl *OwnerRD, const ASTContext &Ctx,
    ClassInitFact &Fact, llvm::DenseSet<const FunctionDecl *> &Visited,
    unsigned Depth) {
  if (!S)
    return;
  class InitBodyScanner : public DynamicRecursiveASTVisitor {
  public:
    const RecordDecl *OwnerRD;
    const ASTContext &Ctx;
    ClassInitFact &Fact;
    llvm::DenseSet<const FunctionDecl *> &Visited;
    unsigned Depth;

    InitBodyScanner(const RecordDecl *OwnerRD, const ASTContext &Ctx,
                    ClassInitFact &Fact,
                    llvm::DenseSet<const FunctionDecl *> &Visited,
                    unsigned Depth)
        : OwnerRD(OwnerRD), Ctx(Ctx), Fact(Fact), Visited(Visited),
          Depth(Depth) {}

    bool VisitCallExpr(CallExpr *CE) override {
      std::string Feat;
      if (isSetFeatureCall(CE, Feat)) {
        Fact.Features.insert(Feat);
        return true;
      }
      if (Depth < 2) {
        if (const FunctionDecl *Callee = CE->getDirectCallee()) {
          if (const FunctionDecl *Def = Callee->getDefinition()) {
            if (Def->hasBody() && Def->getStorageClass() == SC_Static &&
                !Visited.contains(Def)) {
              Visited.insert(Def);
              scanInitFnBodyForClassFact(Def->getBody(), OwnerRD, Ctx, Fact,
                                         Visited, Depth + 1);
            }
          }
        }
      }
      return true;
    }

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() != BO_Assign)
        return true;
      const auto *ME =
          dyn_cast_or_null<MemberExpr>(stripCastsAndConstants(BO->getLHS()));
      if (!ME)
        return true;
      const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl());
      if (!FD || !FD->getParent() ||
          FD->getParent()->getCanonicalDecl() != OwnerRD)
        return true;
      if (std::optional<int64_t> Val = integerValue(BO->getRHS(), Ctx)) {
        StringRef FName = FD->getName();
        if (*Val > 0) {
          Fact.NonZeroFields.insert(FName);
          Fact.ZeroFields.erase(FName);
        } else if (*Val == 0 && !Fact.NonZeroFields.contains(FName)) {
          Fact.ZeroFields.insert(FName);
        }
      }
      return true;
    }
  } Scanner(OwnerRD, Ctx, Fact, Visited, Depth);
  Scanner.TraverseStmt(const_cast<Stmt *>(S));
}

static bool extractFeatureGuardAtoms(const Expr *Cond, bool Negated,
                                     SmallVectorImpl<std::string> &Req,
                                     SmallVectorImpl<std::string> &Excl) {
  Cond = stripCastsAndConstants(Cond);
  if (!Cond)
    return false;
  if (const auto *UO = dyn_cast<UnaryOperator>(Cond)) {
    if (UO->getOpcode() == UO_LNot)
      return extractFeatureGuardAtoms(UO->getSubExpr(), !Negated, Req, Excl);
    return false;
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(Cond)) {
    if (BO->getOpcode() == BO_LAnd && !Negated)
      return extractFeatureGuardAtoms(BO->getLHS(), false, Req, Excl) &&
             extractFeatureGuardAtoms(BO->getRHS(), false, Req, Excl);
    if (BO->getOpcode() == BO_LOr && Negated)
      return extractFeatureGuardAtoms(BO->getLHS(), true, Req, Excl) &&
             extractFeatureGuardAtoms(BO->getRHS(), true, Req, Excl);
    return false;
  }
  if (const auto *CE = dyn_cast<CallExpr>(Cond)) {
    std::string Feat;
    if (isFeatureQueryCall(CE, Feat)) {
      if (Negated)
        Excl.push_back(Feat);
      else
        Req.push_back(Feat);
      return true;
    }
  }
  return false;
}

static void scanStmtForImplications(
    const Stmt *S, StringRef StructKey,
    SmallVectorImpl<std::pair<const Expr *, bool>> &GuardStack,
    SmallVectorImpl<FeatureImplicationRule> &Rules) {
  if (!S)
    return;
  if (const auto *IFS = dyn_cast<IfStmt>(S)) {
    const Expr *Cond = IFS->getCond();
    GuardStack.push_back({Cond, false});
    scanStmtForImplications(IFS->getThen(), StructKey, GuardStack, Rules);
    GuardStack.pop_back();
    if (const Stmt *ElseS = IFS->getElse()) {
      GuardStack.push_back({Cond, true});
      scanStmtForImplications(ElseS, StructKey, GuardStack, Rules);
      GuardStack.pop_back();
    }
    return;
  }
  if (const auto *CE = dyn_cast<CallExpr>(S)) {
    std::string ImpliedFeat;
    if (!GuardStack.empty() && isSetFeatureCall(CE, ImpliedFeat)) {
      FeatureImplicationRule R;
      R.StructKey = StructKey.str();
      R.Implied = ImpliedFeat;
      bool AllValid = true;
      for (const auto &G : GuardStack) {
        if (!extractFeatureGuardAtoms(G.first, G.second, R.Required,
                                      R.Excluded)) {
          AllValid = false;
          break;
        }
      }
      if (AllValid && (!R.Required.empty() || !R.Excluded.empty()))
        Rules.push_back(std::move(R));
    }
    return;
  }
  for (const Stmt *Child : S->children())
    if (Child)
      scanStmtForImplications(Child, StructKey, GuardStack, Rules);
}

static void collectTUClassAndImplicationFacts(
    const TranslationUnitDecl *TU, ASTContext &Ctx,
    SmallVectorImpl<ClassInitFact> &Classes,
    SmallVectorImpl<FeatureImplicationRule> &Implications) {
  SourceManager &SM = Ctx.getSourceManager();

  class FactCollector : public DynamicRecursiveASTVisitor {
  public:
    const TranslationUnitDecl *TU;
    ASTContext &Ctx;
    SourceManager &SM;
    SmallVectorImpl<ClassInitFact> &Classes;
    SmallVectorImpl<FeatureImplicationRule> &Implications;
    llvm::DenseSet<const InitListExpr *> SeenILEs;

    FactCollector(const TranslationUnitDecl *TU, ASTContext &Ctx,
                  SourceManager &SM, SmallVectorImpl<ClassInitFact> &Classes,
                  SmallVectorImpl<FeatureImplicationRule> &Implications)
        : TU(TU), Ctx(Ctx), SM(SM), Classes(Classes),
          Implications(Implications) {}

    bool VisitInitListExpr(InitListExpr *ILE) override {
      const InitListExpr *Sem = semanticInitList(ILE);
      if (!Sem || !SeenILEs.insert(Sem).second)
        return true;
      if (!SM.isInMainFile(SM.getExpansionLoc(Sem->getBeginLoc())))
        return true;
      const RecordDecl *RD = Sem->getType()->getAsRecordDecl();
      if (!RD || isRecordNamed(RD, "VMStateDescription") ||
          isRecordNamed(RD, "VMStateField") || isRecordNamed(RD, "Property"))
        return true;

      if (const Expr *AbsE = fieldInitializer(Sem, "abstract")) {
        if (integerValue(AbsE, Ctx).value_or(0) != 0)
          return true;
      }

      const Expr *InitE = fieldInitializer(Sem, "instance_init");
      if (!InitE)
        InitE = fieldInitializer(Sem, "initfn");
      const FunctionDecl *InitFn = referencedFunction(InitE);
      if (!InitFn || !InitFn->hasBody())
        return true;

      std::string CName = stringLiteralValue(fieldInitializer(Sem, "name"));
      if (CName.empty() && InitFn->getIdentifier())
        CName = InitFn->getName().str();
      if (CName.empty())
        return true;

      const RecordDecl *OwnerRD = inferTargetStructForFn(InitFn);
      if (!OwnerRD)
        return true;
      std::string SKey = canonicalRecordKey(OwnerRD, TU);
      if (SKey.empty())
        return true;

      ClassInitFact Fact;
      Fact.StructKey = SKey;
      Fact.ClassName = CName;
      Fact.InitFnName = InitFn->getNameAsString();
      llvm::DenseSet<const FunctionDecl *> Visited;
      Visited.insert(InitFn);
      scanInitFnBodyForClassFact(InitFn->getBody(), OwnerRD, Ctx, Fact, Visited,
                                 0);
      Classes.push_back(std::move(Fact));
      return true;
    }

    bool VisitFunctionDecl(FunctionDecl *FD) override {
      if (!FD->doesThisDeclarationHaveABody() || !FD->getIdentifier())
        return true;
      if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
        return true;
      const RecordDecl *OwnerRD = inferTargetStructForFn(FD);
      if (!OwnerRD)
        return true;
      std::string SKey = canonicalRecordKey(OwnerRD, TU);
      if (SKey.empty())
        return true;
      SmallVector<std::pair<const Expr *, bool>, 4> GuardStack;
      scanStmtForImplications(FD->getBody(), SKey, GuardStack, Implications);
      return true;
    }
  } Collector(TU, Ctx, SM, Classes, Implications);

  Collector.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
}

static void applyFeatureImplications(
    SmallVectorImpl<ClassInitFact> &Classes,
    ArrayRef<FeatureImplicationRule> Rules) {
  for (ClassInitFact &Cls : Classes) {
    bool Changed = true;
    unsigned Guard = 0;
    while (Changed && Guard++ < 16) {
      Changed = false;
      for (const FeatureImplicationRule &R : Rules) {
        if (R.StructKey != Cls.StructKey)
          continue;
        if (Cls.Features.contains(R.Implied))
          continue;
        bool Match = true;
        for (const std::string &Req : R.Required) {
          if (!Cls.Features.contains(Req)) {
            Match = false;
            break;
          }
        }
        if (!Match)
          continue;
        for (const std::string &Ex : R.Excluded) {
          if (Cls.Features.contains(Ex)) {
            Match = false;
            break;
          }
        }
        if (Match) {
          Cls.Features.insert(R.Implied);
          Changed = true;
        }
      }
    }
  }
}

static bool functionTouchesField(
    const FunctionDecl *FD, const FieldDecl *TargetFD,
    llvm::DenseSet<const FunctionDecl *> &Visited, unsigned Depth = 0) {
  if (!FD || !FD->hasBody() || !TargetFD)
    return false;
  const FieldDecl *CanonFD = TargetFD->getCanonicalDecl();
  class FieldRefScanner : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *CanonFD;
    llvm::DenseSet<const FunctionDecl *> &Visited;
    unsigned Depth;
    bool Hit = false;

    FieldRefScanner(const FieldDecl *CanonFD,
                    llvm::DenseSet<const FunctionDecl *> &Visited,
                    unsigned Depth)
        : CanonFD(CanonFD), Visited(Visited), Depth(Depth) {}

    bool VisitMemberExpr(MemberExpr *ME) override {
      if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
        if (FD->getCanonicalDecl() == CanonFD) {
          Hit = true;
          return false;
        }
      }
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      if (Depth < 2) {
        if (const FunctionDecl *Callee = CE->getDirectCallee()) {
          if (const FunctionDecl *Def = Callee->getDefinition()) {
            if (Def->hasBody() && Def->getStorageClass() == SC_Static &&
                !Visited.contains(Def)) {
              Visited.insert(Def);
              if (functionTouchesField(Def, CanonFD, Visited, Depth + 1)) {
                Hit = true;
                return false;
              }
            }
          }
        }
      }
      return true;
    }
  } Scanner(CanonFD, Visited, Depth);
  Scanner.TraverseStmt(FD->getBody());
  return Scanner.Hit;
}

static std::optional<bool> evalNeededExprOnClass(const Expr *E,
                                                 const RecordDecl *OwnerRD,
                                                 const ClassInitFact &Cls) {
  E = stripCastsAndConstants(E);
  if (!E)
    return std::nullopt;
  if (const auto *UO = dyn_cast<UnaryOperator>(E)) {
    if (UO->getOpcode() == UO_LNot) {
      if (std::optional<bool> Sub = evalNeededExprOnClass(UO->getSubExpr(), OwnerRD, Cls))
        return !*Sub;
    }
    return std::nullopt;
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(E)) {
    if (BO->getOpcode() == BO_LAnd) {
      std::optional<bool> L = evalNeededExprOnClass(BO->getLHS(), OwnerRD, Cls);
      if (L && !*L)
        return false;
      std::optional<bool> R = evalNeededExprOnClass(BO->getRHS(), OwnerRD, Cls);
      if (R && !*R)
        return false;
      if (L && *L && R && *R)
        return true;
      return std::nullopt;
    }
    if (BO->getOpcode() == BO_LOr) {
      std::optional<bool> L = evalNeededExprOnClass(BO->getLHS(), OwnerRD, Cls);
      if (L && *L)
        return true;
      std::optional<bool> R = evalNeededExprOnClass(BO->getRHS(), OwnerRD, Cls);
      if (R && *R)
        return true;
      if (L && !*L && R && !*R)
        return false;
      return std::nullopt;
    }
    return std::nullopt;
  }
  if (const auto *CE = dyn_cast<CallExpr>(E)) {
    std::string Feat;
    if (isFeatureQueryCall(CE, Feat))
      return Cls.Features.contains(Feat);
    return std::nullopt;
  }
  if (const auto *ME = dyn_cast<MemberExpr>(E)) {
    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
      if (FD->getParent() && FD->getParent()->getCanonicalDecl() == OwnerRD) {
        StringRef FName = FD->getName();
        if (Cls.NonZeroFields.contains(FName))
          return true;
        return false;
      }
    }
  }
  return std::nullopt;
}

static std::optional<bool> evalNeededFnOnClass(const FunctionDecl *NeededFn,
                                               const RecordDecl *OwnerRD,
                                               const ClassInitFact &Cls) {
  if (!NeededFn || !NeededFn->hasBody())
    return std::nullopt;
  class ReturnCollector : public DynamicRecursiveASTVisitor {
  public:
    SmallVector<const ReturnStmt *, 4> Returns;
    bool VisitReturnStmt(ReturnStmt *RS) override {
      Returns.push_back(RS);
      return true;
    }
  } RC;
  RC.TraverseStmt(NeededFn->getBody());
  if (RC.Returns.size() != 1 || !RC.Returns[0]->getRetValue())
    return std::nullopt;
  return evalNeededExprOnClass(RC.Returns[0]->getRetValue(), OwnerRD, Cls);
}

struct StrictCountValidateBound {
  const RecordDecl *OwnerRD = nullptr;
  const FieldDecl *CountFD = nullptr;
  std::string ExprText;
};

static void collectStrictCountValidateBounds(
    const Expr *E, ASTContext &Ctx,
    SmallVectorImpl<StrictCountValidateBound> &Out) {
  E = stripCastsAndConstants(E);
  if (!E)
    return;
  if (const auto *BO = dyn_cast<BinaryOperator>(E)) {
    if (BO->getOpcode() == BO_LAnd) {
      collectStrictCountValidateBounds(BO->getLHS(), Ctx, Out);
      collectStrictCountValidateBounds(BO->getRHS(), Ctx, Out);
      return;
    }
    if (BO->getOpcode() != BO_LT && BO->getOpcode() != BO_GT)
      return;
    const Expr *ValE = (BO->getOpcode() == BO_LT) ? BO->getLHS() : BO->getRHS();
    const Expr *BoundE =
        (BO->getOpcode() == BO_LT) ? BO->getRHS() : BO->getLHS();

    const Expr *RawVal = ValE->IgnoreParenImpCasts();
    if (!RawVal->getType()->isUnsignedIntegerType() ||
        RawVal->getType()->isBooleanType())
      return;

    const auto *ME = dyn_cast_or_null<MemberExpr>(stripCastsAndConstants(BoundE));
    if (!ME || !ME->isArrow())
      return;
    const auto *CountFD = dyn_cast<FieldDecl>(ME->getMemberDecl());
    if (!CountFD || !CountFD->getType()->isIntegerType() ||
        !CountFD->getParent())
      return;
    const Expr *Base = stripCastsAndConstants(ME->getBase());
    if (!isa_and_nonnull<DeclRefExpr>(Base))
      return;

    StrictCountValidateBound Item;
    Item.OwnerRD = cast<RecordDecl>(CountFD->getParent()->getCanonicalDecl());
    Item.CountFD = CountFD->getCanonicalDecl();
    llvm::raw_string_ostream SOS(Item.ExprText);
    BO->printPretty(SOS, nullptr, Ctx.getPrintingPolicy());
    Out.push_back(std::move(Item));
  }
}

//===----------------------------------------------------------------------===//
// Checker class
//===----------------------------------------------------------------------===//

class QEMUMigrationLifecycleChecker
    : public Checker<check::ASTDecl<TranslationUnitDecl>> {
  std::string DumpClassCountManifest;
  std::string ClassCountManifest;
  mutable bool ManifestLoaded = false;
  mutable SmallVector<ClassInitFact, 64> ManifestClasses;
  mutable SmallVector<FeatureImplicationRule, 32> ManifestImplications;

  void emitDiagnostic(BugReporter &BR, ASTContext &Ctx, const Decl *D,
                      SourceLocation Loc, SourceRange Range,
                      StringRef BugName, StringRef Message) const {
    PathDiagnosticLocation PDLoc(Loc, Ctx.getSourceManager());
    SmallVector<SourceRange, 1> Ranges;
    if (Range.isValid())
      Ranges.push_back(Range);
    BR.EmitBasicReport(D, this, BugName, "QEMU migration lifecycle", Message,
                       PDLoc, Ranges);
  }

  void checkRule1AndRule2(const LifecycleIndex &Idx, ASTContext &Ctx,
                          BugReporter &BR) const {
    for (const VMSDInfo &VMSD : Idx.VMSDs) {
      if (VMSD.Unmigratable || !VMSD.FieldsList)
        continue;

      // Check Rule 2b on subsections with .needed:
      if (VMSD.HasNeeded && VMSD.NeededFn && VMSD.NeededFn->hasBody()) {
        for (const Expr *FElem : VMSD.FieldsList->inits()) {
          const InitListExpr *FInit = semanticInitList(FElem);
          if (!FInit)
            continue;
          uint64_t Flags = static_cast<uint64_t>(
              integerValue(fieldInitializer(FInit, "flags"), Ctx).value_or(0));
          if (Flags & VMS_END)
            break;
          if (!(Flags & VMS_POINTER) || (Flags & VMS_ALLOC))
            continue;
          OffsetTarget OT =
              extractOffsetTarget(fieldInitializer(FInit, "offset"));
          if (!OT.OwnerRecord || !OT.DirectField)
            continue;

          // Only flag .needed if OwnerRecord conditionally allocates DirectField
          // in realize, and .needed uses DirectField without NULL guard.
          bool AnyRealizeForOwner = false;
          bool DefinitelyAllocated = false;
          bool SawCondWrite = false;
          for (const FunctionDecl *RFn : Idx.RealizeFns) {
            if (!functionTouchesRecord(RFn, OT.OwnerRecord))
              continue;
            AnyRealizeForOwner = true;
            llvm::DenseSet<const FunctionDecl *> Visited;
            PathAssignSummary Sum = analyzeStmtForFieldAssign(
                RFn->getBody(), OT.DirectField, Ctx, 0, Visited);
            if (Sum.DefinitelyAssigned && Sum.SawNonNullWrite)
              DefinitelyAllocated = true;
            if (Sum.SawNonNullWrite)
              SawCondWrite = true;
          }
          if (AnyRealizeForOwner && SawCondWrite && !DefinitelyAllocated) {
            // Check if NeededFn checks DirectField for NULL before passing/deref
            class NeededNullCheck : public DynamicRecursiveASTVisitor {
            public:
              const FieldDecl *Target;
              bool CheckedInIfOrLogical = false;
              SourceLocation UseLoc;
              explicit NeededNullCheck(const FieldDecl *F) : Target(F) {}

              static bool touchesField(const Stmt *S, const FieldDecl *F) {
                class TF : public DynamicRecursiveASTVisitor {
                public:
                  const FieldDecl *F;
                  bool Hit = false;
                  explicit TF(const FieldDecl *F) : F(F) {}
                  bool VisitMemberExpr(MemberExpr *ME) override {
                    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
                      if (FD->getCanonicalDecl() == F)
                        Hit = true;
                    return true;
                  }
                } T(F);
                T.TraverseStmt(const_cast<Stmt *>(S));
                return T.Hit;
              }

              bool VisitIfStmt(IfStmt *IFS) override {
                if (touchesField(IFS->getCond(), Target))
                  CheckedInIfOrLogical = true;
                return true;
              }
              bool VisitBinaryOperator(BinaryOperator *BO) override {
                if (BO->isLogicalOp() && touchesField(BO->getLHS(), Target))
                  CheckedInIfOrLogical = true;
                return true;
              }
              bool VisitCallExpr(CallExpr *CE) override {
                for (const Expr *A : CE->arguments()) {
                  if (touchesField(A, Target) && UseLoc.isInvalid())
                    UseLoc = CE->getExprLoc();
                }
                return true;
              }
            } NNC(OT.DirectField);
            NNC.TraverseStmt(VMSD.NeededFn->getBody());
            if (NNC.UseLoc.isValid() && !NNC.CheckedInIfOrLogical) {
              SmallString<256> Msg;
              llvm::raw_svector_ostream OS(Msg);
              OS << "VMState subsection '" << VMSD.Name << "' .needed callback '"
                 << VMSD.NeededFn->getName() << "' uses pointer field '"
                 << OT.DirectField->getName()
                 << "' without a NULL check, but realize allocates it only "
                    "conditionally";
              emitDiagnostic(BR, Ctx, VMSD.NeededFn, NNC.UseLoc,
                             SourceRange(NNC.UseLoc),
                             "Subsection .needed dereferences conditional pointer",
                             Msg);
            }
          }
        }
      }

      if (VMSD.HasNeeded)
        continue;

      for (const Expr *FElem : VMSD.FieldsList->inits()) {
        const InitListExpr *FInit = semanticInitList(FElem);
        if (!FInit)
          continue;
        uint64_t Flags = static_cast<uint64_t>(
            integerValue(fieldInitializer(FInit, "flags"), Ctx).value_or(0));
        if (Flags & VMS_END)
          break;

        int64_t FVer =
            integerValue(fieldInitializer(FInit, "version_id"), Ctx).value_or(0);
        if (FVer > VMSD.VersionId)
          continue;

        bool HasFieldExists =
            !isNullExpr(fieldInitializer(FInit, "field_exists"), Ctx);
        if (HasFieldExists)
          continue;

        OffsetTarget OT =
            extractOffsetTarget(fieldInitializer(FInit, "offset"));
        if (!OT.OwnerRecord || !OT.DirectField)
          continue;

        // --- Rule 1: Conditional VMS_POINTER field ---
        if ((Flags & VMS_POINTER) &&
            !(Flags & (VMS_ALLOC | VMS_ARRAY_OF_POINTER | VMS_NO_STATE |
                       VMS_VARRAY | VMS_VBUFFER))) {
          bool UnconditionallyAllocated = false;
          bool SawConditionalAlloc = false;
          const FunctionDecl *CondFn = nullptr;
          SourceLocation CondWriteLoc;

          auto CheckFnSet = [&](const llvm::DenseSet<const FunctionDecl *> &Set) {
            for (const FunctionDecl *Fn : Set) {
              if (!functionTouchesRecord(Fn, OT.OwnerRecord))
                continue;
              llvm::DenseSet<const FunctionDecl *> Visited;
              PathAssignSummary Sum = analyzeStmtForFieldAssign(
                  Fn->getBody(), OT.DirectField, Ctx, 0, Visited);
              if (Sum.DefinitelyAssigned && Sum.SawNonNullWrite) {
                UnconditionallyAllocated = true;
              } else if (Sum.SawNonNullWrite) {
                SawConditionalAlloc = true;
                CondFn = Fn;
                CondWriteLoc = Sum.FirstWriteLoc;
              }
            }
          };

          CheckFnSet(Idx.RealizeFns);
          CheckFnSet(Idx.InitFns);

          if (SawConditionalAlloc && !UnconditionallyAllocated && CondFn) {
            SmallString<256> Msg;
            llvm::raw_svector_ostream OS(Msg);
            OS << "VMStateDescription '" << VMSD.Name
               << "' unconditionally migrates VMS_POINTER field '"
               << OT.DirectField->getName() << "' (version " << FVer
               << " <= " << VMSD.VersionId << "), but '" << CondFn->getName()
               << "' allocates it only conditionally with no field_exists or "
                  ".needed guard";
            SourceLocation Loc = FInit->getBeginLoc();
            emitDiagnostic(BR, Ctx, VMSD.Decl, Loc, FInit->getSourceRange(),
                           "Conditionally allocated VMState pointer", Msg);
          }
        }

        // --- Rule 2a: Fixed VMSTATE_STRUCT_ARRAY vs partial realize loop ---
        if ((Flags & (VMS_STRUCT | VMS_ARRAY)) == (VMS_STRUCT | VMS_ARRAY) &&
            !(Flags & VMS_VARRAY)) {
          std::optional<int64_t> SavedCount =
              integerValue(fieldInitializer(FInit, "num"), Ctx);
          if (!SavedCount || *SavedCount <= 1)
            continue;

          // If the element VMStateDescription is defined in this TU with an
          // explicit fields table containing only flat non-pointer scalars/arrays
          // and no callbacks/subsections, saving zeroed unused slots is benign.
          if (const InitListExpr *SubVMSD = semanticInitList(
                  referencedInitializer(fieldInitializer(FInit, "vmsd")))) {
            bool HasCallbacksOrSubs =
                referencedFunction(fieldInitializer(SubVMSD, "pre_save")) ||
                referencedFunction(fieldInitializer(SubVMSD, "post_load")) ||
                referencedFunction(fieldInitializer(SubVMSD, "needed")) ||
                semanticInitList(
                    referencedInitializer(fieldInitializer(SubVMSD, "subsections")));
            const InitListExpr *SubFields = semanticInitList(
                referencedInitializer(fieldInitializer(SubVMSD, "fields")));
            if (!HasCallbacksOrSubs && SubFields && SubFields->getNumInits() > 0) {
              bool PurelyFlat = true;
              bool SawAnyField = false;
              for (const Expr *SFE : SubFields->inits()) {
                const InitListExpr *SFInit = semanticInitList(SFE);
                if (!SFInit) {
                  PurelyFlat = false;
                  break;
                }
                uint64_t SFlags = static_cast<uint64_t>(
                    integerValue(fieldInitializer(SFInit, "flags"), Ctx)
                        .value_or(0));
                if (SFlags & VMS_END)
                  break;
                SawAnyField = true;
                if (SFlags & (VMS_POINTER | VMS_STRUCT | VMS_ARRAY_OF_POINTER)) {
                  PurelyFlat = false;
                  break;
                }
              }
              if (SawAnyField && PurelyFlat)
                continue;
            }
          }

          for (const FunctionDecl *RFn : Idx.RealizeFns) {
            if (!functionTouchesRecord(RFn, OT.OwnerRecord))
              continue;

            class LoopScanner : public DynamicRecursiveASTVisitor {
            public:
              const FieldDecl *ArrField;
              const FunctionDecl *RFn;
              int64_t SavedCount;
              ASTContext &Ctx;
              bool FoundPartial = false;
              std::string BoundDesc;

              LoopScanner(const FieldDecl *ArrField, const FunctionDecl *RFn,
                          int64_t SavedCount, ASTContext &Ctx)
                  : ArrField(ArrField), RFn(RFn), SavedCount(SavedCount),
                    Ctx(Ctx) {}

              bool VisitForStmt(ForStmt *FS) override {
                if (!FS->getBody() || !FS->getCond())
                  return true;
                llvm::DenseSet<const VarDecl *> Aliases;
                if (!exprReferencesArrayFieldElement(FS->getBody(), ArrField,
                                                     Aliases))
                  return true;

                // Extract loop induction variable from condition LHS.
                const auto *BO = dyn_cast_or_null<BinaryOperator>(
                    stripCastsAndConstants(FS->getCond()));
                if (!BO)
                  return true;
                const auto *LHSRef = dyn_cast_or_null<DeclRefExpr>(
                    stripCastsAndConstants(BO->getLHS()));
                const auto *LoopVD =
                    LHSRef ? dyn_cast<VarDecl>(LHSRef->getDecl()) : nullptr;
                if (!LoopVD)
                  return true;

                std::optional<int64_t> ConstBound = resolveLoopUpperBoundConst(
                    FS->getCond(), LoopVD, RFn, Ctx);
                if (ConstBound) {
                  if (*ConstBound < SavedCount) {
                    FoundPartial = true;
                    BoundDesc = std::to_string(*ConstBound);
                  }
                } else {
                  FoundPartial = true;
                  const Expr *RHS = stripCastsAndConstants(BO->getRHS());
                  std::string S;
                  llvm::raw_string_ostream SOS(S);
                  RHS->printPretty(SOS, nullptr, Ctx.getPrintingPolicy());
                  BoundDesc = SOS.str();
                }
                return true;
              }
            } LS(OT.DirectField, RFn, *SavedCount, Ctx);

            LS.TraverseStmt(RFn->getBody());
            if (LS.FoundPartial) {
              SmallString<256> Msg;
              llvm::raw_svector_ostream OS(Msg);
              OS << "VMStateDescription '" << VMSD.Name
                 << "' unconditionally saves " << *SavedCount
                 << " elements of struct array '" << OT.DirectField->getName()
                 << "', but '" << RFn->getName() << "' only realizes '"
                 << LS.BoundDesc << "' elements";
              SourceLocation Loc = FInit->getBeginLoc();
              emitDiagnostic(
                  BR, Ctx, VMSD.Decl, Loc, FInit->getSourceRange(),
                  "VMState struct array exceeds realized element count", Msg);
              break;
            }
          }
        }
      }
    }
  }

  void checkRule3SubPageRamPtr(const TranslationUnitDecl *TU, ASTContext &Ctx,
                               BugReporter &BR) const {
    SourceManager &SM = Ctx.getSourceManager();

    class RamPtrVisitor : public DynamicRecursiveASTVisitor {
    public:
      const QEMUMigrationLifecycleChecker &Checker;
      ASTContext &Ctx;
      SourceManager &SM;
      BugReporter &BR;
      const FunctionDecl *CurrentFn = nullptr;

      RamPtrVisitor(const QEMUMigrationLifecycleChecker &Checker,
                    ASTContext &Ctx, SourceManager &SM, BugReporter &BR)
          : Checker(Checker), Ctx(Ctx), SM(SM), BR(BR) {}

      bool TraverseFunctionDecl(FunctionDecl *FD) override {
        if (!FD->doesThisDeclarationHaveABody())
          return true;
        if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
          return true;
        // Skip the definition of memory_region_init_ram_device_ptr itself.
        if (FD->getIdentifier() &&
            (FD->getName() == "memory_region_init_ram_device_ptr" ||
             FD->getName() == "memory_region_init_ram_ptr"))
          return true;
        const FunctionDecl *Saved = CurrentFn;
        CurrentFn = FD;
        bool Ret = DynamicRecursiveASTVisitor::TraverseFunctionDecl(FD);
        CurrentFn = Saved;
        return Ret;
      }

      bool VisitCallExpr(CallExpr *CE) override {
        if (!CurrentFn)
          return true;
        StringRef Name = calleeName(CE);
        if (Name != "memory_region_init_ram_ptr" &&
            Name != "memory_region_init_ram_device_ptr")
          return true;
        if (CE->getNumArgs() < 5)
          return true;

        const Expr *SizeExpr = CE->getArg(3);
        const Expr *PtrExpr = CE->getArg(4);

        if (exprUsesPageAlignOrPageSize(SizeExpr, SM))
          return true;

        bool SizeKnownPageMultiple = false;
        if (std::optional<int64_t> ConstSz = integerValue(SizeExpr, Ctx)) {
          if (*ConstSz > 0 && (*ConstSz % 4096) == 0)
            SizeKnownPageMultiple = true;
        }
        if (SizeKnownPageMultiple)
          return true;

        std::string AllocDesc;
        if (!backingPtrIsSubPageAlloc(PtrExpr, CurrentFn, Ctx, SM, AllocDesc))
          return true;

        bool RegisteredRam = functionCallsVmstateRegisterRam(CurrentFn);
        // Report when registered for migration via vmstate_register_ram (certain
        // heap over-read/over-write on save/load) or when heap/static buffer is
        // demonstrably smaller than a host page.
        if (!RegisteredRam)
          return true;

        std::string SizePrinted;
        {
          llvm::raw_string_ostream SOS(SizePrinted);
          SizeExpr->printPretty(SOS, nullptr, Ctx.getPrintingPolicy());
        }

        SmallString<256> Msg;
        llvm::raw_svector_ostream OS(Msg);
        OS << Name << "() initializes a RAMBlock (rounded up to host page size) "
           << "with non-page-multiple size '" << SizePrinted << "' backed by "
           << AllocDesc
           << " and registers it with vmstate_register_ram(), causing migration "
              "save/load to read and write past the allocation";
        Checker.emitDiagnostic(BR, Ctx, CurrentFn, CE->getExprLoc(),
                               CE->getSourceRange(),
                               "RAM region backing buffer smaller than RAMBlock",
                               Msg);
        return true;
      }
    } Visitor(*this, Ctx, SM, BR);

    Visitor.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
  }

  void scanPostLoadStmt(const Stmt *S, const VMSDInfo &VMSD,
                        const FunctionDecl *RootFn,
                        llvm::SmallVectorImpl<const Expr *> &ActiveGuards,
                        llvm::DenseSet<const FunctionDecl *> &VisitedHelpers,
                        unsigned Depth, ASTContext &Ctx, BugReporter &BR,
                        llvm::DenseSet<unsigned> &ReportedLines) const {
    if (!S)
      return;

    if (const auto *CS = dyn_cast<CompoundStmt>(S)) {
      size_t InitialGuards = ActiveGuards.size();
      for (const Stmt *Child : CS->body()) {
        // Handle early-return guard: `if (!msix_present(d)) return 0;`
        if (const auto *IFS = dyn_cast<IfStmt>(Child)) {
          if (!IFS->getElse() && stmtDefinitelyReturns(IFS->getThen())) {
            const Expr *C = stripCastsAndConstants(IFS->getCond());
            if (const auto *UO = dyn_cast_or_null<UnaryOperator>(C)) {
              if (UO->getOpcode() == UO_LNot) {
                ActiveGuards.push_back(UO->getSubExpr());
                continue;
              }
            }
          }
        }
        scanPostLoadStmt(Child, VMSD, RootFn, ActiveGuards, VisitedHelpers,
                         Depth, Ctx, BR, ReportedLines);
      }
      ActiveGuards.truncate(InitialGuards);
      return;
    }

    if (const auto *IFS = dyn_cast<IfStmt>(S)) {
      scanPostLoadStmt(IFS->getCond(), VMSD, RootFn, ActiveGuards,
                       VisitedHelpers, Depth, Ctx, BR, ReportedLines);
      ActiveGuards.push_back(IFS->getCond());
      scanPostLoadStmt(IFS->getThen(), VMSD, RootFn, ActiveGuards,
                       VisitedHelpers, Depth, Ctx, BR, ReportedLines);
      ActiveGuards.pop_back();
      if (IFS->getElse()) {
        // Note: in the else branch, Cond is FALSE, so Cond does NOT guard it!
        scanPostLoadStmt(IFS->getElse(), VMSD, RootFn, ActiveGuards,
                         VisitedHelpers, Depth, Ctx, BR, ReportedLines);
      }
      return;
    }

    if (const auto *CE = dyn_cast<CallExpr>(S)) {
      for (const Expr *Arg : CE->arguments())
        scanPostLoadStmt(Arg, VMSD, RootFn, ActiveGuards, VisitedHelpers, Depth,
                         Ctx, BR, ReportedLines);

      StringRef Name = calleeName(CE);
      CapKind Kind = classifyCapabilityCall(Name);
      if (Kind != CapKind::None) {
        bool Guarded = false;
        for (const Expr *G : ActiveGuards) {
          if (exprIsCapabilityGuard(G, Kind)) {
            Guarded = true;
            break;
          }
        }
        if (!Guarded) {
          unsigned Line = Ctx.getSourceManager().getExpansionLineNumber(
              CE->getExprLoc());
          if (ReportedLines.insert(Line).second) {
            StringRef CapLabel = Kind == CapKind::MSIX
                                     ? "MSI-X"
                                     : (Kind == CapKind::MSI ? "MSI" : "PCIe");
            SmallString<256> Msg;
            llvm::raw_svector_ostream OS(Msg);
            OS << "post_load path '" << RootFn->getName()
               << "' (VMStateDescription '" << VMSD.Name << "') calls "
               << CapLabel << " helper '" << Name
               << "()' without checking that the capability is present/enabled "
                  "on the device";
            emitDiagnostic(
                BR, Ctx, RootFn, CE->getExprLoc(), CE->getSourceRange(),
                "Unconditional optional capability call in post_load", Msg);
          }
        }
        return;
      }

      // Traverse 1-hop static helper in same TU
      if (Depth < 1) {
        if (const FunctionDecl *Callee = CE->getDirectCallee()) {
          if (const FunctionDecl *Def = Callee->getDefinition()) {
            if (Def->hasBody() && Def->getStorageClass() == SC_Static &&
                !VisitedHelpers.contains(Def)) {
              VisitedHelpers.insert(Def);
              scanPostLoadStmt(Def->getBody(), VMSD, RootFn, ActiveGuards,
                               VisitedHelpers, Depth + 1, Ctx, BR,
                               ReportedLines);
              VisitedHelpers.erase(Def);
            }
          }
        }
      }
      return;
    }

    for (const Stmt *Child : S->children()) {
      if (Child)
        scanPostLoadStmt(Child, VMSD, RootFn, ActiveGuards, VisitedHelpers,
                         Depth, Ctx, BR, ReportedLines);
    }
  }

  void checkRule4PostLoadCapabilities(const LifecycleIndex &Idx, ASTContext &Ctx,
                                      BugReporter &BR) const {
    llvm::DenseSet<unsigned> ReportedLines;
    for (const VMSDInfo &VMSD : Idx.VMSDs) {
      if (VMSD.Unmigratable || !VMSD.PostLoadFn || !VMSD.PostLoadFn->hasBody())
        continue;
      // Skip capability-specific subsections guarded by .needed (e.g. msix/pcie).
      if (VMSD.HasNeeded && VMSD.NeededFn && VMSD.NeededFn->hasBody()) {
        StringRef VName = VMSD.Name;
        if (VName.contains_insensitive("msix") ||
            VName.contains_insensitive("msi") ||
            VName.contains_insensitive("pcie"))
          continue;
      }
      if (VMSD.Name == "PCIDevice" || VMSD.Name == "PCIEDevice")
        continue;

      llvm::SmallVector<const Expr *, 8> ActiveGuards;
      llvm::DenseSet<const FunctionDecl *> VisitedHelpers;
      VisitedHelpers.insert(VMSD.PostLoadFn);
      scanPostLoadStmt(VMSD.PostLoadFn->getBody(), VMSD, VMSD.PostLoadFn,
                       ActiveGuards, VisitedHelpers, 0, Ctx, BR, ReportedLines);
    }
  }

  void dumpClassCountFacts(ArrayRef<ClassInitFact> Classes,
                           ArrayRef<FeatureImplicationRule> Implications) const {
    if (DumpClassCountManifest.empty() ||
        (Classes.empty() && Implications.empty()))
      return;
    std::error_code EC;
    llvm::raw_fd_ostream OS(DumpClassCountManifest, EC,
                            llvm::sys::fs::OF_Append | llvm::sys::fs::OF_Text);
    if (EC)
      return;
    for (const ClassInitFact &C : Classes) {
      std::string FeatCsv = joinSortedSet(C.Features);
      std::string NZCsv = joinSortedSet(C.NonZeroFields);
      std::string ZCsv = joinSortedSet(C.ZeroFields);
      OS << "CLASS\t" << C.StructKey << "\t" << C.ClassName << "\t"
         << C.InitFnName << "\t" << (FeatCsv.empty() ? "-" : FeatCsv) << "\t"
         << (NZCsv.empty() ? "-" : NZCsv) << "\t"
         << (ZCsv.empty() ? "-" : ZCsv) << "\n";
    }
    for (const FeatureImplicationRule &R : Implications) {
      std::string ReqCsv = joinVec(R.Required);
      std::string ExCsv = joinVec(R.Excluded);
      OS << "IMPLY\t" << R.StructKey << "\t" << (ReqCsv.empty() ? "-" : ReqCsv)
         << "\t" << (ExCsv.empty() ? "-" : ExCsv) << "\t" << R.Implied << "\n";
    }
  }

  void ensureClassManifestLoaded(ASTContext &Ctx) const {
    if (ManifestLoaded || ClassCountManifest.empty())
      return;
    ManifestLoaded = true;
    auto &VFS =
        Ctx.getSourceManager().getFileManager().getVirtualFileSystem();
    auto BufOrErr = VFS.getBufferForFile(ClassCountManifest);
    if (!BufOrErr)
      return;
    llvm::StringSet<> SeenClasses;
    llvm::StringSet<> SeenImplications;
    SmallVector<StringRef, 64> Lines;
    (*BufOrErr)->getBuffer().split(Lines, '\n', -1, false);
    for (StringRef Line : Lines) {
      Line = Line.trim();
      if (Line.empty() || Line.starts_with("#"))
        continue;
      SmallVector<StringRef, 8> Cols;
      Line.split(Cols, '\t');
      if (Cols[0] == "CLASS" && Cols.size() >= 7) {
        std::string DedupKey =
            (Cols[1] + "|" + Cols[2] + "|" + Cols[3]).str();
        if (!SeenClasses.insert(DedupKey).second)
          continue;
        ClassInitFact F;
        F.StructKey = Cols[1].str();
        F.ClassName = Cols[2].str();
        F.InitFnName = Cols[3].str();
        splitCsvIntoSet(Cols[4], F.Features);
        splitCsvIntoSet(Cols[5], F.NonZeroFields);
        splitCsvIntoSet(Cols[6], F.ZeroFields);
        ManifestClasses.push_back(std::move(F));
      } else if (Cols[0] == "IMPLY" && Cols.size() >= 5) {
        if (!SeenImplications.insert(Line).second)
          continue;
        FeatureImplicationRule R;
        R.StructKey = Cols[1].str();
        splitCsvIntoVec(Cols[2], R.Required);
        splitCsvIntoVec(Cols[3], R.Excluded);
        R.Implied = Cols[4].str();
        ManifestImplications.push_back(std::move(R));
      }
    }
  }

  void checkRule5UnsatisfiableValidate(
      const TranslationUnitDecl *TU, const LifecycleIndex &Idx,
      ArrayRef<ClassInitFact> LocalClasses,
      ArrayRef<FeatureImplicationRule> LocalImplications, ASTContext &Ctx,
      BugReporter &BR) const {
    ensureClassManifestLoaded(Ctx);

    SmallVector<ClassInitFact, 64> AllClasses;
    llvm::StringSet<> SeenClassKeys;
    auto AddClasses = [&](ArrayRef<ClassInitFact> Src) {
      for (const ClassInitFact &C : Src) {
        std::string Key = C.StructKey + "|" + C.ClassName + "|" + C.InitFnName;
        if (SeenClassKeys.insert(Key).second)
          AllClasses.push_back(C);
      }
    };
    AddClasses(LocalClasses);
    AddClasses(ManifestClasses);
    if (AllClasses.empty())
      return;

    SmallVector<FeatureImplicationRule, 32> AllImplications;
    AllImplications.append(LocalImplications.begin(), LocalImplications.end());
    AllImplications.append(ManifestImplications.begin(),
                           ManifestImplications.end());
    applyFeatureImplications(AllClasses, AllImplications);

    for (const VMSDInfo &VMSD : Idx.VMSDs) {
      if (VMSD.Unmigratable || !VMSD.FieldsList)
        continue;
      if (VMSD.HasNeeded && (!VMSD.NeededFn || !VMSD.NeededFn->hasBody()))
        continue;

      for (const Expr *FElem : VMSD.FieldsList->inits()) {
        const InitListExpr *FInit = semanticInitList(FElem);
        if (!FInit)
          continue;
        uint64_t Flags = static_cast<uint64_t>(
            integerValue(fieldInitializer(FInit, "flags"), Ctx).value_or(0));
        if (Flags & VMS_END)
          break;
        if ((Flags & (VMS_MUST_EXIST | VMS_NO_STATE)) !=
            (VMS_MUST_EXIST | VMS_NO_STATE))
          continue;

        const FunctionDecl *ValFn =
            referencedFunction(fieldInitializer(FInit, "field_exists"));
        if (!ValFn || !ValFn->hasBody())
          continue;

        class ReturnCollector : public DynamicRecursiveASTVisitor {
        public:
          SmallVector<const ReturnStmt *, 4> Returns;
          bool VisitReturnStmt(ReturnStmt *RS) override {
            Returns.push_back(RS);
            return true;
          }
        } RC;
        RC.TraverseStmt(ValFn->getBody());
        if (RC.Returns.empty())
          continue;
        const Expr *FinalRet = RC.Returns.back()->getRetValue();
        if (!FinalRet)
          continue;
        bool EarlierReturnsOnlyFalse = true;
        for (size_t I = 0; I + 1 < RC.Returns.size(); ++I) {
          std::optional<int64_t> CVal =
              integerValue(RC.Returns[I]->getRetValue(), Ctx);
          if (!CVal || *CVal != 0) {
            EarlierReturnsOnlyFalse = false;
            break;
          }
        }
        if (!EarlierReturnsOnlyFalse)
          continue;

        SmallVector<StrictCountValidateBound, 4> Bounds;
        collectStrictCountValidateBounds(FinalRet, Ctx, Bounds);
        for (const StrictCountValidateBound &B : Bounds) {
          if (VMSD.HasNeeded) {
            llvm::DenseSet<const FunctionDecl *> Visited;
            Visited.insert(VMSD.NeededFn);
            if (functionTouchesField(VMSD.NeededFn, B.CountFD, Visited))
              continue;
          }

          std::string OwnerKey = canonicalRecordKey(B.OwnerRD, TU);
          if (OwnerKey.empty())
            continue;
          StringRef CountName = B.CountFD->getName();

          // Verify CountFD is class-configured (either a sibling class sets it
          // > 0 in initfn or a class explicitly assigns it 0).
          bool AnyClassSetsNonZero = false;
          for (const ClassInitFact &C : AllClasses) {
            if (C.StructKey == OwnerKey &&
                C.NonZeroFields.contains(CountName)) {
              AnyClassSetsNonZero = true;
              break;
            }
          }

          SmallVector<const ClassInitFact *, 4> ZeroMatchingClasses;
          for (const ClassInitFact &C : AllClasses) {
            if (C.StructKey != OwnerKey)
              continue;
            bool CountIsZero = C.ZeroFields.contains(CountName) ||
                               (AnyClassSetsNonZero &&
                                !C.NonZeroFields.contains(CountName));
            if (!CountIsZero)
              continue;
            if (VMSD.HasNeeded) {
              std::optional<bool> NeededVal =
                  evalNeededFnOnClass(VMSD.NeededFn, B.OwnerRD, C);
              if (!NeededVal || !*NeededVal)
                continue;
            }
            ZeroMatchingClasses.push_back(&C);
          }

          if (!ZeroMatchingClasses.empty()) {
            const ClassInitFact *Ex = ZeroMatchingClasses[0];
            std::string ValLabel =
                stringLiteralValue(fieldInitializer(FInit, "name"));
            if (ValLabel.empty())
              ValLabel = ValFn->getNameAsString();

            SmallString<320> Msg;
            llvm::raw_svector_ostream OS(Msg);
            OS << "VMStateDescription '" << VMSD.Name
               << "' validator '" << ValFn->getName() << "' (\"" << ValLabel
               << "\") requires '" << B.ExprText
               << "', which is unsatisfiable when '" << CountName
               << "' is 0 (class '" << Ex->ClassName << "' in '"
               << Ex->InitFnName << "' leaves '" << CountName << " == 0'";
            if (VMSD.HasNeeded && VMSD.NeededFn)
              OS << " while satisfying '" << VMSD.NeededFn->getName() << "()'";
            if (ZeroMatchingClasses.size() > 1)
              OS << ", +" << (ZeroMatchingClasses.size() - 1) << " more";
            OS << ")";

            SourceLocation Loc = FInit->getBeginLoc();
            emitDiagnostic(BR, Ctx, VMSD.Decl, Loc, FInit->getSourceRange(),
                           "Unsatisfiable VMSTATE_VALIDATE for zero count",
                           Msg);
            break;
          }
        }
      }
    }
  }

public:
  void setDumpClassCountManifest(StringRef Path) {
    DumpClassCountManifest = Path.str();
  }

  void setClassCountManifest(StringRef Path) {
    ClassCountManifest = Path.str();
  }

  void checkASTDecl(const TranslationUnitDecl *TU, AnalysisManager &Mgr,
                    BugReporter &BR) const {
    ASTContext &Ctx = Mgr.getASTContext();
    LifecycleIndex Idx = buildLifecycleIndex(TU, Ctx);
    SmallVector<ClassInitFact, 16> LocalClasses;
    SmallVector<FeatureImplicationRule, 8> LocalImplications;
    collectTUClassAndImplicationFacts(TU, Ctx, LocalClasses, LocalImplications);
    dumpClassCountFacts(LocalClasses, LocalImplications);
    checkRule1AndRule2(Idx, Ctx, BR);
    checkRule3SubPageRamPtr(TU, Ctx, BR);
    checkRule4PostLoadCapabilities(Idx, Ctx, BR);
    checkRule5UnsatisfiableValidate(TU, Idx, LocalClasses, LocalImplications,
                                    Ctx, BR);
  }
};

} // namespace

void ento::registerQEMUMigrationLifecycleChecker(CheckerManager &Mgr) {
  auto *Checker = Mgr.registerChecker<QEMUMigrationLifecycleChecker>();
  Checker->setDumpClassCountManifest(
      Mgr.getAnalyzerOptions().getCheckerStringOption(
          Checker, "DumpClassCountManifest"));
  Checker->setClassCountManifest(
      Mgr.getAnalyzerOptions().getCheckerStringOption(
          Checker, "ClassCountManifest"));
}

bool ento::shouldRegisterQEMUMigrationLifecycleChecker(
    const CheckerManager &Mgr) {
  return true;
}

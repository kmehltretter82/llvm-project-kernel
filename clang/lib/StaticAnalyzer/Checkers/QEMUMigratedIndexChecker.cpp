//===- QEMUMigratedIndexChecker.cpp ------------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// AST-level checker (alpha.qemu.MigratedIndex) for QEMU Bug Hunt V5 Part 2.1:
//
// Finds scalar integer VMState fields that are used as an index or copy length
// into a fixed-size array member on the device struct, with:
//   - no post_load / VMSTATE_VALIDATE bounds check or clamp on that field,
//   - no natural unsigned bit-width bound (e.g. uint8_t indexing [256]),
//   - no bitmask / modulo / MIN clamp at the use expression, and
//   - no bounds check on that field in the enclosing function prior to the use.
//
// Emits at most ONE ranked diagnostic per (VMStateDescription, field), naming
// the VMSD, struct, field, target array, element count, callback function, and
// priority score so downstream tooling (qemu-statecheck patch-trigger) can
// rank and test candidates directly without 1,100+ path-sensitive duplicates.
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DynamicRecursiveASTVisitor.h"
#include "clang/AST/Expr.h"
#include "clang/AST/RecursiveASTVisitor.h"
#include "clang/AST/Stmt.h"
#include "clang/AST/Type.h"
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
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"
#include <optional>
#include <string>

using namespace clang;
using namespace ento;

namespace {

static constexpr uint64_t VMS_SINGLE = 0x001;
static constexpr uint64_t VMS_POINTER = 0x002;
static constexpr uint64_t VMS_ARRAY = 0x004;
static constexpr uint64_t VMS_STRUCT = 0x008;
static constexpr uint64_t VMS_BUFFER = 0x020;
static constexpr uint64_t VMS_VBUFFER = 0x100;
static constexpr uint64_t VMS_MUST_EXIST = 0x1000;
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
  if (const auto *UO = dyn_cast<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripCastsAndConstants(UO->getSubExpr());
  if (const auto *CLA = dyn_cast<CompoundLiteralExpr>(E))
    return CLA->getInitializer();
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl())) {
      if (const VarDecl *Def = VD->getDefinition())
        VD = Def;
      return VD->getInit();
    }
  return E;
}

static std::optional<int64_t> integerValue(const Expr *E, ASTContext &Ctx) {
  if (!E || E->isValueDependent())
    return std::nullopt;
  Expr::EvalResult Result;
  if (!E->EvaluateAsInt(Result, Ctx))
    return std::nullopt;
  const llvm::APSInt &Val = Result.Val.getInt();
  if (Val.getSignificantBits() > 64)
    return std::nullopt;
  return Val.getSExtValue();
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

static StringRef calleeName(const CallExpr *CE) {
  if (!CE)
    return "";
  if (const FunctionDecl *FD = CE->getDirectCallee())
    if (FD->getIdentifier())
      return FD->getName();
  return "";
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
    bool Invalid = false;

    bool VisitOffsetOfExpr(OffsetOfExpr *OOE) override {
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
  if (Finder.Invalid)
    return {};
  return Finder.Found;
}

// Check whether a function (e.g. post_load or VMSTATE_VALIDATE callback, up to
// helper depth 2) bounds-checks, asserts, masks, or resets TargetFD.
static bool functionBoundsOrClampsField(
    const FunctionDecl *Fn, const FieldDecl *TargetFD, unsigned Depth,
    llvm::DenseSet<const FunctionDecl *> &Visited) {
  if (!Fn || !Fn->hasBody() || Depth > 2 || Visited.contains(Fn))
    return false;
  Visited.insert(Fn);

  class GuardFinder : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *TargetFD;
    unsigned Depth;
    llvm::DenseSet<const FunctionDecl *> &Visited;
    bool Guarded = false;

    GuardFinder(const FieldDecl *TargetFD, unsigned Depth,
                llvm::DenseSet<const FunctionDecl *> &Visited)
        : TargetFD(TargetFD), Depth(Depth), Visited(Visited) {}

    static bool exprMentionsField(const Expr *E, const FieldDecl *Target) {
      if (!E)
        return false;
      class MF : public DynamicRecursiveASTVisitor {
      public:
        const FieldDecl *Target;
        bool Hit = false;
        explicit MF(const FieldDecl *T) : Target(T) {}
        bool VisitMemberExpr(MemberExpr *ME) override {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
            if (FD->getCanonicalDecl() == Target) {
              Hit = true;
              return false;
            }
          return true;
        }
      } V(Target);
      V.TraverseStmt(const_cast<Expr *>(E));
      return V.Hit;
    }

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      // Comparison involving TargetFD (if (s->idx >= N) return -EINVAL;)
      if (BO->isComparisonOp() && exprMentionsField(BO, TargetFD)) {
        Guarded = true;
        return false;
      }
      // Assignment / compound-assignment / mask / clamp writing to TargetFD
      if (BO->isAssignmentOp()) {
        if (const auto *ME = dyn_cast_or_null<MemberExpr>(
                stripCastsAndConstants(BO->getLHS()))) {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
            if (FD->getCanonicalDecl() == TargetFD) {
              Guarded = true;
              return false;
            }
          }
        }
      }
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      StringRef Name = calleeName(CE);
      if (Name.contains("assert") || Name.contains("MIN") ||
          Name.contains("clamp")) {
        for (const Expr *Arg : CE->arguments()) {
          if (exprMentionsField(Arg, TargetFD)) {
            Guarded = true;
            return false;
          }
        }
      }
      if (const FunctionDecl *Callee = CE->getDirectCallee()) {
        if (const FunctionDecl *Def = Callee->getDefinition()) {
          if (functionBoundsOrClampsField(Def, TargetFD, Depth + 1, Visited)) {
            Guarded = true;
            return false;
          }
        }
      }
      return true;
    }
  } GF(TargetFD, Depth, Visited);

  GF.TraverseStmt(Fn->getBody());
  return GF.Guarded;
}

static bool isLifecycleSetupOrSaveFunction(const FunctionDecl *FD) {
  if (!FD || !FD->getIdentifier())
    return false;
  StringRef N = FD->getName();
  return N.ends_with("_realize") || N.ends_with("_unrealize") ||
         N.ends_with("_init") || N.ends_with("_instance_init") ||
         N.ends_with("_class_init") || N.ends_with("_reset") ||
         N.ends_with("_reset_hold") || N.ends_with("_reset_enter") ||
         N.ends_with("_pre_save") || N.ends_with("_needed") ||
         N.ends_with("_finalize") || N.ends_with("_exit");
}

// Check if an index expression directly masks or mods the index below ArrayBound:
// e.g., (s->idx & 0xf) or (s->idx % 16) where bound >= 16.
static bool indexExprIsMaskedBelowBound(const Expr *IdxExpr,
                                        uint64_t ArrayBound, ASTContext &Ctx) {
  IdxExpr = stripCastsAndConstants(IdxExpr);
  if (!IdxExpr)
    return false;
  if (const auto *BO = dyn_cast<BinaryOperator>(IdxExpr)) {
    if (BO->getOpcode() == BO_And) {
      if (auto MaskR = integerValue(BO->getRHS(), Ctx))
        if (*MaskR >= 0 && static_cast<uint64_t>(*MaskR) < ArrayBound)
          return true;
      if (auto MaskL = integerValue(BO->getLHS(), Ctx))
        if (*MaskL >= 0 && static_cast<uint64_t>(*MaskL) < ArrayBound)
          return true;
    }
    if (BO->getOpcode() == BO_Rem) {
      // Unsigned or bounded modulo
      if (IdxExpr->getType()->isUnsignedIntegerType())
        if (auto ModR = integerValue(BO->getRHS(), Ctx))
          if (*ModR > 0 && static_cast<uint64_t>(*ModR) <= ArrayBound)
            return true;
    }
    if (BO->getOpcode() == BO_Shr && IdxExpr->getType()->isUnsignedIntegerType()) {
      uint64_t Bits = Ctx.getIntWidth(BO->getLHS()->getType());
      if (auto Sh = integerValue(BO->getRHS(), Ctx)) {
        if (*Sh > 0 && static_cast<uint64_t>(*Sh) < Bits) {
          uint64_t RemBits = Bits - static_cast<uint64_t>(*Sh);
          if (RemBits < 63 && (1ULL << RemBits) <= ArrayBound)
            return true;
        }
      }
    }
  }
  if (const auto *CO = dyn_cast<ConditionalOperator>(IdxExpr)) {
    // MIN(s->idx, N - 1) expands to a ConditionalOperator
    if (auto TrueV = integerValue(CO->getTrueExpr(), Ctx))
      if (*TrueV >= 0 && static_cast<uint64_t>(*TrueV) < ArrayBound)
        return true;
    if (auto FalseV = integerValue(CO->getFalseExpr(), Ctx))
      if (*FalseV >= 0 && static_cast<uint64_t>(*FalseV) < ArrayBound)
        return true;
  }
  return false;
}

static bool exprDirectlyReadsField(const Expr *E, const FieldDecl *TargetFD,
                                   ASTContext &Ctx) {
  E = stripCastsAndConstants(E);
  if (!E)
    return false;
  // Ignore bit-extractions like (s->reg >> 16) & 0x7 where mask is tiny;
  // handled by indexExprIsMaskedBelowBound, here verify TargetFD is actually
  // part of the arithmetic index value (not inside a call argument to foo(s->x)).
  if (const auto *ME = dyn_cast<MemberExpr>(E)) {
    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
      return FD->getCanonicalDecl() == TargetFD;
    return false;
  }
  if (const auto *UO = dyn_cast<UnaryOperator>(E)) {
    if (UO->isIncrementDecrementOp() || UO->getOpcode() == UO_Plus ||
        UO->getOpcode() == UO_Minus)
      return exprDirectlyReadsField(UO->getSubExpr(), TargetFD, Ctx);
    return false;
  }
  if (const auto *BO = dyn_cast<BinaryOperator>(E)) {
    if (BO->isAdditiveOp() || BO->isMultiplicativeOp() || BO->isBitwiseOp() ||
        BO->isShiftOp())
      return exprDirectlyReadsField(BO->getLHS(), TargetFD, Ctx) ||
             exprDirectlyReadsField(BO->getRHS(), TargetFD, Ctx);
    return false;
  }
  return false;
}

// Check if Fn checks TargetFD in a comparison/assert/mask at an earlier source
// location in Fn than UseLoc, OR in an enclosing loop/if condition.
static bool functionGuardsFieldBeforeUse(const FunctionDecl *Fn,
                                         const FieldDecl *TargetFD,
                                         SourceLocation UseLoc,
                                         SourceManager &SM) {
  if (!Fn || !Fn->hasBody())
    return false;

  class PriorGuardScanner : public DynamicRecursiveASTVisitor {
  public:
    const FieldDecl *TargetFD;
    SourceLocation UseLoc;
    SourceManager &SM;
    bool FoundGuard = false;
    llvm::DenseSet<const VarDecl *> LocalAliases;

    PriorGuardScanner(const FieldDecl *TargetFD, SourceLocation UseLoc,
                      SourceManager &SM)
        : TargetFD(TargetFD), UseLoc(UseLoc), SM(SM) {}

    bool mentionsFieldOrAlias(const Expr *E) const {
      if (!E)
        return false;
      class M : public DynamicRecursiveASTVisitor {
      public:
        const FieldDecl *Target;
        const llvm::DenseSet<const VarDecl *> &Aliases;
        bool Hit = false;
        M(const FieldDecl *T, const llvm::DenseSet<const VarDecl *> &A)
            : Target(T), Aliases(A) {}
        bool VisitMemberExpr(MemberExpr *ME) override {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl()))
            if (FD->getCanonicalDecl() == Target) {
              Hit = true;
              return false;
            }
          return true;
        }
        bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
          if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
            if (Aliases.contains(VD->getCanonicalDecl())) {
              Hit = true;
              return false;
            }
          return true;
        }
      } V(TargetFD, LocalAliases);
      V.TraverseStmt(const_cast<Expr *>(E));
      return V.Hit;
    }

    bool VisitVarDecl(VarDecl *VD) override {
      if (VD->hasLocalStorage() && VD->hasInit() &&
          mentionsFieldOrAlias(VD->getInit())) {
        LocalAliases.insert(VD->getCanonicalDecl());
      }
      return true;
    }

    bool isBeforeUse(SourceLocation Loc) const {
      if (Loc.isInvalid() || UseLoc.isInvalid())
        return false;
      return SM.isBeforeInTranslationUnit(SM.getExpansionLoc(Loc),
                                          SM.getExpansionLoc(UseLoc));
    }

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (!isBeforeUse(BO->getBeginLoc()))
        return true;
      if (BO->isComparisonOp() && mentionsFieldOrAlias(BO)) {
        FoundGuard = true;
        return false;
      }
      // Prior mask/clamp assignment: s->idx &= ...; or s->idx = 0;
      if (BO->isAssignmentOp()) {
        if (const auto *ME = dyn_cast_or_null<MemberExpr>(
                stripCastsAndConstants(BO->getLHS()))) {
          if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
            if (FD->getCanonicalDecl() == TargetFD &&
                BO->getOpcode() != BO_AddAssign &&
                BO->getOpcode() != BO_SubAssign) {
              FoundGuard = true;
              return false;
            }
          }
        }
      }
      return true;
    }

    bool VisitSwitchStmt(SwitchStmt *SS) override {
      if (isBeforeUse(SS->getBeginLoc()) &&
          mentionsFieldOrAlias(SS->getCond())) {
        FoundGuard = true;
        return false;
      }
      return true;
    }
  } PGS(TargetFD, UseLoc, SM);

  PGS.TraverseStmt(Fn->getBody());
  return PGS.FoundGuard;
}

struct MigratedFieldCandidate {
  const VarDecl *VMSDDecl = nullptr;
  std::string VMSDName;
  const RecordDecl *OwnerRecord = nullptr;
  const FieldDecl *Field = nullptr;
  bool IsSigned = false;
  unsigned BitWidth = 32;
};

struct RankedSinkHit {
  SourceLocation Loc;
  SourceRange Range;
  const FunctionDecl *EnclosingFn = nullptr;
  std::string ArrayName;
  uint64_t ArrayExtent = 0;
  bool IsWriteSink = false;
  bool IsMemcpyLen = false;
  int Score = 0;
};

class QEMUMigratedIndexChecker
    : public Checker<check::ASTDecl<TranslationUnitDecl>> {

public:
  void checkASTDecl(const TranslationUnitDecl *TU, AnalysisManager &Mgr,
                    BugReporter &BR) const {
    ASTContext &Ctx = Mgr.getASTContext();
    SourceManager &SM = Ctx.getSourceManager();

    // 1. Collect unvalidated migrated scalar integer fields in main-file VMSDs.
    llvm::SmallVector<MigratedFieldCandidate, 32> Candidates;
    llvm::DenseMap<const FieldDecl *, unsigned> FieldToCandidateIdx;

    for (const Decl *D : TU->decls()) {
      const auto *VD = dyn_cast<VarDecl>(D);
      if (!VD || !VD->hasInit())
        continue;
      if (!SM.isInMainFile(SM.getExpansionLoc(VD->getLocation())))
        continue;
      const RecordDecl *RD = VD->getType()->getAsRecordDecl();
      if (!isRecordNamed(RD, "VMStateDescription"))
        continue;
      const InitListExpr *ILE = semanticInitList(VD->getInit());
      if (!ILE)
        continue;
      if (integerValue(fieldInitializer(ILE, "unmigratable"), Ctx).value_or(0) !=
          0)
        continue;

      std::string VName = stringLiteralValue(fieldInitializer(ILE, "name"));
      if (VName.empty())
        VName = VD->getNameAsString();
      int64_t MaxVer =
          integerValue(fieldInitializer(ILE, "version_id"), Ctx).value_or(0);
      const FunctionDecl *PostLoadFn =
          referencedFunction(fieldInitializer(ILE, "post_load"));
      const InitListExpr *FieldsList =
          semanticInitList(referencedInitializer(fieldInitializer(ILE, "fields")));
      if (!FieldsList)
        continue;

      // Collect any VMSTATE_VALIDATE callbacks in this VMSD
      llvm::SmallVector<const FunctionDecl *, 4> ValidateFns;
      for (const Expr *FElem : FieldsList->inits()) {
        const InitListExpr *FInit = semanticInitList(FElem);
        if (!FInit)
          continue;
        uint64_t Flags = static_cast<uint64_t>(
            integerValue(fieldInitializer(FInit, "flags"), Ctx).value_or(0));
        if (Flags & VMS_END)
          break;
        if (Flags & VMS_MUST_EXIST) {
          if (const FunctionDecl *VFn =
                  referencedFunction(fieldInitializer(FInit, "field_exists")))
            ValidateFns.push_back(VFn);
        }
      }

      for (const Expr *FElem : FieldsList->inits()) {
        const InitListExpr *FInit = semanticInitList(FElem);
        if (!FInit)
          continue;
        uint64_t Flags = static_cast<uint64_t>(
            integerValue(fieldInitializer(FInit, "flags"), Ctx).value_or(0));
        if (Flags & VMS_END)
          break;
        if (Flags &
            (VMS_POINTER | VMS_STRUCT | VMS_ARRAY | VMS_BUFFER | VMS_VBUFFER))
          continue;
        if (!(Flags & VMS_SINGLE))
          continue;

        int64_t FVer =
            integerValue(fieldInitializer(FInit, "version_id"), Ctx).value_or(0);
        if (FVer > MaxVer)
          continue;

        OffsetTarget OT =
            extractOffsetTarget(fieldInitializer(FInit, "offset"));
        if (!OT.OwnerRecord || !OT.DirectField)
          continue;

        QualType FT = OT.DirectField->getType();
        if (!FT->isIntegerType() || FT->isBooleanType() ||
            FT->isEnumeralType())
          continue;

        // Check post_load and VMSTATE_VALIDATE bounds!
        bool Validated = false;
        if (PostLoadFn) {
          llvm::DenseSet<const FunctionDecl *> Vis;
          if (functionBoundsOrClampsField(PostLoadFn, OT.DirectField, 0, Vis))
            Validated = true;
        }
        for (const FunctionDecl *VFn : ValidateFns) {
          llvm::DenseSet<const FunctionDecl *> Vis;
          if (functionBoundsOrClampsField(VFn, OT.DirectField, 0, Vis))
            Validated = true;
        }
        if (Validated)
          continue;

        if (FieldToCandidateIdx.contains(OT.DirectField))
          continue;

        MigratedFieldCandidate Cand;
        Cand.VMSDDecl = VD;
        Cand.VMSDName = VName;
        Cand.OwnerRecord = OT.OwnerRecord;
        Cand.Field = OT.DirectField;
        Cand.IsSigned = FT->isSignedIntegerType();
        Cand.BitWidth = Ctx.getIntWidth(FT);

        FieldToCandidateIdx[OT.DirectField] = Candidates.size();
        Candidates.push_back(std::move(Cand));
      }
    }

    if (Candidates.empty())
      return;

    // 2. Scan runtime device functions in main file for unguarded array-index
    //    or memcpy-length uses of Candidates.
    llvm::DenseMap<unsigned, RankedSinkHit> BestHitPerCandidate;

    class SinkFinder : public DynamicRecursiveASTVisitor {
    public:
      ASTContext &Ctx;
      SourceManager &SM;
      const llvm::SmallVectorImpl<MigratedFieldCandidate> &Candidates;
      const llvm::DenseMap<const FieldDecl *, unsigned> &FieldMap;
      llvm::DenseMap<unsigned, RankedSinkHit> &BestHits;
      const FunctionDecl *CurrentFn = nullptr;
      const Expr *CurrentAssignLHS = nullptr;

      SinkFinder(ASTContext &Ctx, SourceManager &SM,
                 const llvm::SmallVectorImpl<MigratedFieldCandidate> &Candidates,
                 const llvm::DenseMap<const FieldDecl *, unsigned> &FieldMap,
                 llvm::DenseMap<unsigned, RankedSinkHit> &BestHits)
          : Ctx(Ctx), SM(SM), Candidates(Candidates), FieldMap(FieldMap),
            BestHits(BestHits) {}

      bool TraverseFunctionDecl(FunctionDecl *FD) override {
        if (!FD->doesThisDeclarationHaveABody())
          return true;
        if (!SM.isInMainFile(SM.getExpansionLoc(FD->getLocation())))
          return true;
        if (isLifecycleSetupOrSaveFunction(FD))
          return true;
        const FunctionDecl *Saved = CurrentFn;
        CurrentFn = FD;
        bool R = DynamicRecursiveASTVisitor::TraverseFunctionDecl(FD);
        CurrentFn = Saved;
        return R;
      }

      bool TraverseBinaryOperator(BinaryOperator *BO) override {
        if (BO->isAssignmentOp()) {
          const Expr *Saved = CurrentAssignLHS;
          CurrentAssignLHS = stripCastsAndConstants(BO->getLHS());
          DynamicRecursiveASTVisitor::TraverseStmt(BO->getLHS());
          CurrentAssignLHS = Saved;
          DynamicRecursiveASTVisitor::TraverseStmt(BO->getRHS());
          return true;
        }
        return DynamicRecursiveASTVisitor::TraverseBinaryOperator(BO);
      }

      void recordCandidateHit(unsigned CandIdx, const RankedSinkHit &Hit) {
        auto It = BestHits.find(CandIdx);
        if (It == BestHits.end() || Hit.Score > It->second.Score)
          BestHits[CandIdx] = Hit;
      }

      bool VisitArraySubscriptExpr(ArraySubscriptExpr *ASE) override {
        if (!CurrentFn)
          return true;
        const Expr *Base = stripCastsAndConstants(ASE->getBase());
        const auto *ArrME = dyn_cast_or_null<MemberExpr>(Base);
        if (!ArrME)
          return true;
        const auto *ArrFD = dyn_cast<FieldDecl>(ArrME->getMemberDecl());
        if (!ArrFD || !ArrFD->getIdentifier())
          return true;
        const ConstantArrayType *CAT =
            Ctx.getAsConstantArrayType(ArrFD->getType());
        if (!CAT || CAT->getSize().getActiveBits() > 64)
          return true;
        uint64_t ArrLen = CAT->getZExtSize();
        if (ArrLen <= 1 || ArrLen > 65536)
          return true;
        if (Decl::isFlexibleArrayMemberLike(
                Ctx, ArrFD, ArrFD->getType(),
                Ctx.getLangOpts().getStrictFlexArraysLevel(), true))
          return true;

        const Expr *IdxE = ASE->getIdx();
        for (unsigned I = 0; I < Candidates.size(); ++I) {
          const MigratedFieldCandidate &C = Candidates[I];
          if (!exprDirectlyReadsField(IdxE, C.Field, Ctx))
            continue;

          // Natural unsigned type-width bound (e.g. uint8_t indexing >= 256)
          if (!C.IsSigned && C.BitWidth < 64 && (1ULL << C.BitWidth) <= ArrLen)
            continue;

          if (indexExprIsMaskedBelowBound(IdxE, ArrLen, Ctx))
            continue;

          if (functionGuardsFieldBeforeUse(CurrentFn, C.Field,
                                           ASE->getExprLoc(), SM))
            continue;

          bool IsWrite = (stripCastsAndConstants(ASE) == CurrentAssignLHS);
          int Score = 60;
          if (IsWrite)
            Score += 20; // OOB write ranks higher than OOB read
          if (C.IsSigned)
            Score += 10; // Signed negative index also possible
          if (ArrLen <= 64)
            Score += 5;
          if (CurrentFn->getIdentifier() &&
              (CurrentFn->getName().contains("write") ||
               CurrentFn->getName().contains("read") ||
               CurrentFn->getName().contains("post_load")))
            Score += 10;

          RankedSinkHit Hit;
          Hit.Loc = ASE->getExprLoc();
          Hit.Range = ASE->getSourceRange();
          Hit.EnclosingFn = CurrentFn;
          Hit.ArrayName = ArrFD->getNameAsString();
          Hit.ArrayExtent = ArrLen;
          Hit.IsWriteSink = IsWrite;
          Hit.IsMemcpyLen = false;
          Hit.Score = Score;
          recordCandidateHit(I, Hit);
        }
        return true;
      }

      bool VisitCallExpr(CallExpr *CE) override {
        if (!CurrentFn || CE->getNumArgs() < 3)
          return true;
        StringRef Name = calleeName(CE);
        if (Name != "memcpy" && Name != "memmove" && Name != "memset")
          return true;

        const Expr *LenExpr = CE->getArg(2);
        // Check if arg 0 or arg 1 is a fixed-size member buffer
        for (unsigned ArgI : {0u, 1u}) {
          if (Name == "memset" && ArgI == 1)
            continue;
          const Expr *BufArg = stripCastsAndConstants(CE->getArg(ArgI));
          if (const auto *UO = dyn_cast_or_null<UnaryOperator>(BufArg))
            if (UO->getOpcode() == UO_AddrOf)
              BufArg = stripCastsAndConstants(UO->getSubExpr());
          if (const auto *ASE = dyn_cast_or_null<ArraySubscriptExpr>(BufArg))
            BufArg = stripCastsAndConstants(ASE->getBase());
          const auto *BufME = dyn_cast_or_null<MemberExpr>(BufArg);
          if (!BufME)
            continue;
          const auto *BufFD = dyn_cast<FieldDecl>(BufME->getMemberDecl());
          if (!BufFD || !BufFD->getIdentifier())
            continue;
          const ConstantArrayType *CAT =
              Ctx.getAsConstantArrayType(BufFD->getType());
          if (!CAT || CAT->getSize().getActiveBits() > 64)
            continue;
          uint64_t ElemBytes =
              Ctx.getTypeSizeInChars(CAT->getElementType()).getQuantity();
          uint64_t TotalBytes = CAT->getZExtSize() * ElemBytes;
          if (TotalBytes == 0 || TotalBytes > 65536)
            continue;

          for (unsigned I = 0; I < Candidates.size(); ++I) {
            const MigratedFieldCandidate &C = Candidates[I];
            if (!exprDirectlyReadsField(LenExpr, C.Field, Ctx))
              continue;
            if (!C.IsSigned && C.BitWidth < 64 &&
                (1ULL << C.BitWidth) <= TotalBytes)
              continue;
            if (indexExprIsMaskedBelowBound(LenExpr, TotalBytes + 1, Ctx))
              continue;
            if (functionGuardsFieldBeforeUse(CurrentFn, C.Field,
                                             CE->getExprLoc(), SM))
              continue;

            RankedSinkHit Hit;
            Hit.Loc = CE->getExprLoc();
            Hit.Range = CE->getSourceRange();
            Hit.EnclosingFn = CurrentFn;
            Hit.ArrayName = BufFD->getNameAsString();
            Hit.ArrayExtent = TotalBytes;
            Hit.IsWriteSink = (ArgI == 0);
            Hit.IsMemcpyLen = true;
            Hit.Score = (ArgI == 0 ? 90 : 75);
            recordCandidateHit(I, Hit);
          }
        }
        return true;
      }
    } Finder(Ctx, SM, Candidates, FieldToCandidateIdx, BestHitPerCandidate);

    Finder.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));

    for (const auto &KV : BestHitPerCandidate) {
      const MigratedFieldCandidate &C = Candidates[KV.first];
      const RankedSinkHit &H = KV.second;

      SmallString<256> Msg;
      llvm::raw_svector_ostream OS(Msg);
      OS << "migrated integer field '" << C.Field->getName() << "' (type '"
         << C.Field->getType().getAsString() << "', VMStateDescription '"
         << C.VMSDName << "', struct '" << C.OwnerRecord->getName() << "') ";
      if (H.IsMemcpyLen) {
        OS << "controls " << (H.IsWriteSink ? "write" : "read")
           << " copy length on fixed buffer '" << H.ArrayName << "' ("
           << H.ArrayExtent << " bytes)";
      } else {
        OS << (H.IsWriteSink ? "writes" : "reads") << " fixed array '"
           << H.ArrayName << "[" << H.ArrayExtent << "]'";
      }
      OS << " in '" << H.EnclosingFn->getName()
         << "' without a post_load bound or use-site mask [score=" << H.Score
         << "]";

      PathDiagnosticLocation PDLoc(H.Loc, SM);
      SmallVector<SourceRange, 1> Ranges;
      if (H.Range.isValid())
        Ranges.push_back(H.Range);
      BR.EmitBasicReport(H.EnclosingFn, this,
                         "Unvalidated migrated array index or length",
                         "QEMU migration safety", Msg, PDLoc, Ranges);
    }
  }
};

} // namespace

void ento::registerQEMUMigratedIndexChecker(CheckerManager &Mgr) {
  Mgr.registerChecker<QEMUMigratedIndexChecker>();
}

bool ento::shouldRegisterQEMUMigratedIndexChecker(const CheckerManager &) {
  return true;
}

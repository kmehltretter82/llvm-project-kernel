//===- QEMUGuestReachableAbortChecker.cpp ------------------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
//
// AST-level checker alpha.qemu.GuestReachableAbort (V6 edition).
//
// Flags guest-, network-, disk-image-, or protocol-client-triggerable
// assertions, aborts, exit() calls, and integer division/modulo by zero
// (SIGFPE) with explicit Part 2.2 attacker-model source ranking:
//   - remote-network (source rank 5): NetClientInfo / NetFilterClass receive
//     callbacks and shared packet parsers in net/{eth,net_rx_pkt,net_tx_pkt}.c
//   - protocol-client (source rank 4): VNC client handlers (vnc_read_when),
//     NBD server option/request reads (nbd_read*, nbd_opt_read), WebSocket and
//     socket channel reads (io/channel-websock.c, chardev/char-socket.c)
//   - image-file (source rank 4): block format header/table reads via
//     bdrv_pread, bdrv_co_pread, bdrv_co_preadv, blk_pread, blk_co_pread
//   - guest-user (source rank 3): virtio-gpu virtqueue/DMA payloads reachable
//     by unprivileged guest processes via DRM render nodes
//   - guest-kernel (source rank 2): MMIO/PIO/PCI-config/USB/SCSI/virtqueue/DMA
//
//===----------------------------------------------------------------------===//

#include "clang/AST/ASTContext.h"
#include "clang/AST/Decl.h"
#include "clang/AST/DynamicRecursiveASTVisitor.h"
#include "clang/AST/Expr.h"
#include "clang/AST/ParentMap.h"
#include "clang/AST/Stmt.h"
#include "clang/Basic/Builtins.h"
#include "clang/Basic/SourceManager.h"
#include "clang/StaticAnalyzer/Checkers/BuiltinCheckerRegistration.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugReporter.h"
#include "clang/StaticAnalyzer/Core/BugReporter/BugType.h"
#include "clang/StaticAnalyzer/Core/Checker.h"
#include "clang/StaticAnalyzer/Core/PathSensitive/AnalysisManager.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/FoldingSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/Support/raw_ostream.h"
#include <algorithm>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

using namespace clang;
using namespace ento;

namespace {

const Expr *strip(const Expr *E) {
  if (!E)
    return nullptr;
  for (;;) {
    const Expr *N = E->IgnoreParens();
    if (const auto *CE = dyn_cast<ConstantExpr>(N))
      N = CE->getSubExpr();
    if (const auto *FE = dyn_cast<FullExpr>(N))
      N = FE->getSubExpr();
    if (N == E)
      return E;
    E = N;
  }
}

const Expr *stripAllCasts(const Expr *E) {
  if (!E)
    return nullptr;
  for (;;) {
    const Expr *N = strip(E)->IgnoreParenCasts();
    if (N == E)
      return E;
    E = N;
  }
}

const InitListExpr *semanticInit(const Expr *E) {
  E = stripAllCasts(E);
  if (const auto *CL = dyn_cast_or_null<CompoundLiteralExpr>(E))
    E = stripAllCasts(CL->getInitializer());
  const auto *ILE = dyn_cast_or_null<InitListExpr>(E);
  if (!ILE)
    return nullptr;
  if (!ILE->isSemanticForm())
    if (const InitListExpr *Sem = ILE->getSemanticForm())
      ILE = Sem;
  return ILE;
}

bool recordNamed(const RecordDecl *RD, StringRef Name) {
  if (!RD)
    return false;
  if (RD->getName() == Name)
    return true;
  if (const TypedefNameDecl *TD = RD->getTypedefNameForAnonDecl())
    return TD->getName() == Name;
  return false;
}

bool recordIsWireStruct(const RecordDecl *RD) {
  if (!RD || !RD->isCompleteDefinition())
    return false;
  if (recordNamed(RD, "VirtQueueElement") || recordNamed(RD, "VirtQueue") ||
      recordNamed(RD, "VirtIODevice") || recordNamed(RD, "USBPacket") ||
      recordNamed(RD, "USBDevice") || recordNamed(RD, "USBEndpoint") ||
      recordNamed(RD, "SCSIRequest") || recordNamed(RD, "SCSIDevice") ||
      recordNamed(RD, "PCIDevice") || recordNamed(RD, "DeviceState") ||
      recordNamed(RD, "MemoryRegion") || recordNamed(RD, "QIOChannel") ||
      recordNamed(RD, "VncState") || recordNamed(RD, "NBDClient") ||
      recordNamed(RD, "NBDRequestData") || recordNamed(RD, "BlockDriverState"))
    return false;
  for (const FieldDecl *FD : RD->fields()) {
    QualType FT = FD->getType().getCanonicalType();
    if (FT->isPointerType() || FT->isFunctionPointerType())
      return false;
    if (const RecordDecl *Sub = FT->getAsRecordDecl())
      if (recordNamed(Sub, "DeviceState") || recordNamed(Sub, "Object") ||
          recordNamed(Sub, "QemuMutex") || recordNamed(Sub, "CoMutex"))
        return false;
  }
  return true;
}

const Expr *fieldInit(const InitListExpr *ILE, StringRef Name) {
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

const FunctionDecl *refFunc(const Expr *E) {
  E = stripAllCasts(E);
  if (!E)
    return nullptr;
  if (const auto *UO = dyn_cast<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripAllCasts(UO->getSubExpr());
  if (const auto *DRE = dyn_cast<DeclRefExpr>(E))
    if (const auto *FD = dyn_cast<FunctionDecl>(DRE->getDecl()))
      return FD->getDefinition() ? FD->getDefinition() : FD;
  return nullptr;
}

const VarDecl *refVar(const Expr *E) {
  E = stripAllCasts(E);
  if (const auto *UO = dyn_cast_or_null<UnaryOperator>(E))
    if (UO->getOpcode() == UO_AddrOf)
      E = stripAllCasts(UO->getSubExpr());
  if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(E))
    return dyn_cast<VarDecl>(DRE->getDecl());
  return nullptr;
}

StringRef calleeName(const CallExpr *CE) {
  if (const FunctionDecl *FD = CE ? CE->getDirectCallee() : nullptr)
    if (FD->getIdentifier())
      return FD->getName();
  return "";
}

std::optional<uint64_t> constVal(const Expr *E, const ASTContext &Ctx) {
  if (!E || E->isValueDependent())
    return std::nullopt;
  if (std::optional<llvm::APSInt> V = E->getIntegerConstantExpr(Ctx)) {
    if (V->isSigned() && V->isNegative())
      return std::nullopt;
    return V->getLimitedValue();
  }
  return std::nullopt;
}

bool sameExpr(const Expr *A, const Expr *B, const ASTContext &Ctx) {
  if (!A || !B)
    return false;
  A = stripAllCasts(A);
  B = stripAllCasts(B);
  llvm::FoldingSetNodeID IA, IB;
  A->Profile(IA, Ctx, /*Canonical=*/true);
  B->Profile(IB, Ctx, /*Canonical=*/true);
  return IA == IB;
}

struct Target {
  const VarDecl *Var = nullptr;
  const FieldDecl *Field = nullptr;
};

Target targetOf(const Expr *E) {
  Target T;
  E = stripAllCasts(E);
  if (const auto *UO = dyn_cast_or_null<UnaryOperator>(E)) {
    if (UO->getOpcode() == UO_AddrOf || UO->getOpcode() == UO_Deref)
      return targetOf(UO->getSubExpr());
  }
  if (const auto *BO = dyn_cast_or_null<BinaryOperator>(E)) {
    if (BO->isAdditiveOp())
      return targetOf(BO->getLHS());
  }
  if (const auto *ASE = dyn_cast_or_null<ArraySubscriptExpr>(E))
    return targetOf(ASE->getBase());
  if (const auto *ME = dyn_cast_or_null<MemberExpr>(E)) {
    const Expr *Base = stripAllCasts(ME->getBase());
    if (!ME->isArrow()) {
      if (const auto *DRE = dyn_cast<DeclRefExpr>(Base))
        if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
          if (VD->hasLocalStorage()) {
            T.Var = VD;
            return T;
          }
    } else if (const auto *DRE = dyn_cast<DeclRefExpr>(Base)) {
      if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl()))
        if (VD->getType()->isPointerType())
          if (const RecordDecl *RD =
                  VD->getType()->getPointeeType()->getAsRecordDecl())
            if (recordIsWireStruct(RD)) {
              T.Var = VD;
              return T;
            }
    }
    T.Field = dyn_cast<FieldDecl>(ME->getMemberDecl());
    return T;
  }
  if (const auto *DRE = dyn_cast_or_null<DeclRefExpr>(E))
    T.Var = dyn_cast<VarDecl>(DRE->getDecl());
  return T;
}

enum Rank : unsigned {
  R_None = 0,
  R_AccessSize = 1,
  R_Addr = 3,
  R_Config = 4,
  R_Value = 5,
  R_DMA = 6,
  R_GuestUser = 7,
  R_ImageFile = 8,
  R_Protocol = 9,
  R_Network = 10,
};

static const char *attackerClass(unsigned R) {
  switch (R) {
  case R_Network:
    return "remote-network";
  case R_Protocol:
    return "protocol-client";
  case R_ImageFile:
    return "image-file";
  case R_GuestUser:
    return "guest-user";
  default:
    return "guest-kernel";
  }
}

static unsigned attackerWeight(unsigned R) {
  switch (R) {
  case R_Network:
    return 5;
  case R_Protocol:
  case R_ImageFile:
    return 4;
  case R_GuestUser:
    return 3;
  case R_DMA:
  case R_Value:
  case R_Config:
  case R_Addr:
    return 2;
  default:
    return 1;
  }
}

struct Taint {
  unsigned Rank = R_None;
  std::string Label;
  explicit operator bool() const { return Rank != R_None; }
};

bool better(const Taint &A, const Taint &B) { return A.Rank > B.Rank; }

struct Range {
  uint64_t Lo = 0, Hi = UINT64_MAX;
};

std::optional<Range> join(std::optional<Range> A, std::optional<Range> B) {
  if (!A || !B)
    return std::nullopt;
  return Range{std::min(A->Lo, B->Lo), std::max(A->Hi, B->Hi)};
}

std::optional<Range> meet(std::optional<Range> A, std::optional<Range> B) {
  if (!A)
    return B;
  if (!B)
    return A;
  Range R{std::max(A->Lo, B->Lo), std::min(A->Hi, B->Hi)};
  if (R.Lo > R.Hi)
    return A;
  return R;
}

std::optional<Range> typeRange(QualType T, const ASTContext &Ctx) {
  T = T.getCanonicalType();
  if (T->isBooleanType())
    return Range{0, 1};
  if (!T->isUnsignedIntegerType())
    return std::nullopt;
  uint64_t W = Ctx.getTypeSize(T);
  if (W >= 64)
    return std::nullopt;
  return Range{0, (uint64_t(1) << W) - 1};
}

struct OpsInfo {
  uint64_t ImplMin = 0, ImplMax = 0, ValidMin = 0, ValidMax = 0;
  std::optional<uint64_t> RegionSize;
  bool SizeUnknown = false;

  Range accessSize() const {
    uint64_t IMin = ImplMin ? ImplMin : 1, IMax = ImplMax ? ImplMax : 4;
    uint64_t VMin = ValidMin ? ValidMin : 1, VMax = ValidMax ? ValidMax : 4;
    auto Clamp = [&](uint64_t S) {
      return std::max(IMin, std::min(S, IMax));
    };
    return Range{Clamp(VMin), Clamp(VMax)};
  }
};

struct ParamSeed {
  unsigned Index;
  unsigned Rank;
  const char *What;
  std::optional<Range> R;
};

struct EntryInfo {
  std::string Kind;
  llvm::SmallVector<ParamSeed, 4> Params;
  const OpsInfo *Ops = nullptr;
  unsigned AddrParam = ~0u;
};

class QEMUGuestReachableAbortChecker
    : public Checker<check::ASTDecl<TranslationUnitDecl>> {
public:
  void checkASTDecl(const TranslationUnitDecl *TU, AnalysisManager &Mgr,
                    BugReporter &BR) const;
};

struct FnState {
  const FunctionDecl *FD = nullptr;
  std::unique_ptr<ParentMap> PM;
  llvm::DenseMap<const VarDecl *, Taint> Vars;
  llvm::DenseMap<const VarDecl *, Range> ParamRanges;
  llvm::DenseMap<const VarDecl *, unsigned> ExtraDefs;
  llvm::DenseMap<const VarDecl *, std::optional<Range>> SiteRanges;
  std::optional<Range> ReturnRange;
  const EntryInfo *Entry = nullptr;
  bool ExcludedSink = false;
};

class Analysis {
public:
  Analysis(ASTContext &Ctx, BugReporter &BR,
           const QEMUGuestReachableAbortChecker *Chk)
      : Ctx(Ctx), BR(BR), Chk(Chk), SM(Ctx.getSourceManager()) {
    if (auto FE = SM.getFileEntryRefForID(SM.getMainFileID()))
      MainFileName = FE->getName().str();
  }

  void run(const TranslationUnitDecl *TU);

private:
  ASTContext &Ctx;
  BugReporter &BR;
  const QEMUGuestReachableAbortChecker *Chk;
  const SourceManager &SM;
  std::string MainFileName;

  llvm::SmallVector<const FunctionDecl *, 64> Fns;
  llvm::DenseMap<const FunctionDecl *, std::unique_ptr<FnState>> States;
  llvm::DenseMap<const VarDecl *, std::unique_ptr<OpsInfo>> OpsByVar;
  llvm::DenseMap<const FunctionDecl *, std::unique_ptr<EntryInfo>> Entries;
  llvm::DenseMap<const FieldDecl *, std::optional<Range>> FieldRanges;
  llvm::DenseMap<const FunctionDecl *,
                 llvm::SmallVector<const FunctionDecl *, 4>>
      Callers, Callees;
  llvm::DenseSet<const FunctionDecl *> GuestReachable;
  llvm::DenseSet<const FunctionDecl *> AddressTaken;
  bool Changed = false;

  bool isVirtioGpuTU() const {
    return StringRef(MainFileName).contains("virtio-gpu");
  }
  bool isSharedNetParserTU() const {
    StringRef M(MainFileName);
    return M.ends_with("net/eth.c") || M.ends_with("net/net_rx_pkt.c") ||
           M.ends_with("net/net_tx_pkt.c") || M.ends_with("hw/net/net_rx_pkt.c") ||
           M.ends_with("hw/net/net_tx_pkt.c");
  }
  bool isClientOnlyTU() const {
    StringRef M(MainFileName);
    return M.ends_with("nbd/client.c") || M.ends_with("block/nbd.c") ||
           M.ends_with("system/physmem.c");
  }
  bool isProtocolServerTU() const {
    StringRef M(MainFileName);
    return M.ends_with("nbd/server.c") || M.contains("ui/vnc") ||
           M.ends_with("io/channel-websock.c") ||
           M.ends_with("chardev/char-socket.c");
  }

  void collectFunctions(const TranslationUnitDecl *TU);
  void collectEntries(const TranslationUnitDecl *TU);
  void computeReturnRanges();
  void addEntry(const FunctionDecl *FD, std::string Kind,
                llvm::ArrayRef<ParamSeed> Params, const OpsInfo *Ops,
                unsigned AddrParam);
  void readOps(const VarDecl *VD, const InitListExpr *ILE);
  void readPortio(const InitListExpr *ILE);
  void readNetInfo(const VarDecl *VD, const InitListExpr *ILE);
  void readRecordInit(const VarDecl *VD, const InitListExpr *ILE);

  Taint taintOf(const Stmt *S, FnState &St, unsigned Depth = 0);
  void taintVar(FnState &St, const VarDecl *VD, const Taint &T);
  void storeInto(FnState &St, const Expr *LHS, const Taint &T,
                 const Expr *RHS);
  void propagateFunction(FnState &St);
  void computeReachability();
  void computeSiteRanges();

  std::optional<Range> rangeOf(const Expr *E, FnState &St,
                               const Stmt *At, unsigned Depth = 0);
  std::optional<Range> guardRange(const VarDecl *VD, FnState &St,
                                  const Stmt *At);
  bool provablyTrue(const Expr *C, FnState &St, const Stmt *At);
  bool exitsUnconditionally(const Stmt *S);
  bool precededByInverseGuard(const Expr *Cond, FnState &St,
                              const Stmt *At);

  void checkSinks(FnState &St);
  void checkFifoCalls(FnState &St);
  void report(const Stmt *At, const FunctionDecl *FD, StringRef Name,
              const std::string &Msg);
  bool isMainFile(SourceLocation L) const {
    return L.isValid() && SM.isInMainFile(SM.getExpansionLoc(L));
  }
};

static bool isExcludedFunction(const FunctionDecl *FD) {
  if (!FD || !FD->getIdentifier())
    return false;
  StringRef N = FD->getName();
  if (N.starts_with("hmp_") || N.starts_with("qmp_") ||
      N.ends_with("_load") || N.ends_with("_save") ||
      N.ends_with("_post_load") || N.ends_with("_pre_save") ||
      N.ends_with("_load_request") || N.contains("_vmstate_"))
    return true;
  for (const ParmVarDecl *PV : FD->parameters()) {
    QualType PT = PV->getType();
    if (PT->isPointerType())
      if (const RecordDecl *RD = PT->getPointeeType()->getAsRecordDecl())
        if (recordNamed(RD, "QEMUFile") || recordNamed(RD, "Monitor") ||
            recordNamed(RD, "VMStateDescription"))
          return true;
  }
  return false;
}

void Analysis::collectFunctions(const TranslationUnitDecl *TU) {
  class V : public DynamicRecursiveASTVisitor {
  public:
    Analysis &A;
    explicit V(Analysis &A) : A(A) {}
    bool VisitFunctionDecl(FunctionDecl *FD) override {
      if (FD->doesThisDeclarationHaveABody() && FD->getBody())
        A.Fns.push_back(FD);
      return true;
    }
  } Vis(*this);
  Vis.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));

  for (const FunctionDecl *FD : Fns) {
    auto St = std::make_unique<FnState>();
    St->FD = FD;
    St->PM = std::make_unique<ParentMap>(FD->getBody());
    St->ExcludedSink = isExcludedFunction(FD);
    States[FD] = std::move(St);
  }

  for (const FunctionDecl *FD : Fns) {
    FnState &St = *States[FD];
    class C : public DynamicRecursiveASTVisitor {
    public:
      Analysis &A;
      FnState &St;
      C(Analysis &A, FnState &St) : A(A), St(St) {}
      bool VisitCallExpr(CallExpr *CE) override {
        if (const FunctionDecl *Callee = CE->getDirectCallee())
          if (const FunctionDecl *Def = Callee->getDefinition())
            if (A.States.count(Def)) {
              A.Callees[St.FD].push_back(Def);
              A.Callers[Def].push_back(St.FD);
            }
        return true;
      }
      void def(const Expr *E) {
        Target T = targetOf(E);
        if (T.Var)
          ++St.ExtraDefs[T.Var];
      }
      bool VisitBinaryOperator(BinaryOperator *BO) override {
        if (BO->isAssignmentOp())
          def(BO->getLHS());
        return true;
      }
      bool VisitUnaryOperator(UnaryOperator *UO) override {
        if (UO->isIncrementDecrementOp() || UO->getOpcode() == UO_AddrOf)
          def(UO->getSubExpr());
        return true;
      }
    } CV(*this, St);
    CV.TraverseStmt(FD->getBody());
  }

  class R : public DynamicRecursiveASTVisitor {
  public:
    llvm::DenseMap<const FunctionDecl *, unsigned> Refs, Calls;
    bool VisitDeclRefExpr(DeclRefExpr *DRE) override {
      if (const auto *F = dyn_cast<FunctionDecl>(DRE->getDecl()))
        ++Refs[F->getCanonicalDecl()];
      return true;
    }
    bool VisitCallExpr(CallExpr *CE) override {
      if (const FunctionDecl *F = CE->getDirectCallee())
        if (isa<DeclRefExpr>(CE->getCallee()->IgnoreParenImpCasts()))
          ++Calls[F->getCanonicalDecl()];
      return true;
    }
  } RV;
  RV.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));
  for (const FunctionDecl *FD : Fns) {
    const FunctionDecl *C = FD->getCanonicalDecl();
    if (FD->isExternallyVisible() || RV.Refs.lookup(C) > RV.Calls.lookup(C))
      AddressTaken.insert(FD);
  }
}

void Analysis::computeReturnRanges() {
  for (const FunctionDecl *FD : Fns) {
    if (!FD->getReturnType()->isIntegerType())
      continue;
    FnState &St = *States[FD];
    class RV : public DynamicRecursiveASTVisitor {
    public:
      Analysis &A;
      FnState &St;
      bool SawReturn = false;
      std::optional<Range> Joined;
      RV(Analysis &A, FnState &St) : A(A), St(St) {}
      bool VisitReturnStmt(ReturnStmt *RS) override {
        const Expr *E = RS->getRetValue();
        if (!E)
          return true;
        std::optional<Range> R = std::nullopt;
        if (std::optional<uint64_t> K = constVal(E, A.Ctx))
          R = Range{*K, *K};
        if (!SawReturn) {
          SawReturn = true;
          Joined = R;
        } else {
          Joined = join(Joined, R);
        }
        return true;
      }
    } Vis(*this, St);
    Vis.TraverseStmt(FD->getBody());
    if (Vis.SawReturn && Vis.Joined)
      St.ReturnRange = Vis.Joined;
  }
}

void Analysis::computeSiteRanges() {
  for (unsigned Pass = 0; Pass < 3; ++Pass) {
    for (const FunctionDecl *FD : Fns)
      States[FD]->SiteRanges.clear();
    for (const FunctionDecl *FD : Fns) {
      FnState &St = *States[FD];
      class V : public DynamicRecursiveASTVisitor {
      public:
        Analysis &A;
        FnState &St;
        V(Analysis &A, FnState &St) : A(A), St(St) {}
        bool VisitCallExpr(CallExpr *CE) override {
          const FunctionDecl *Callee = CE->getDirectCallee();
          const FunctionDecl *Def = Callee ? Callee->getDefinition() : nullptr;
          if (!Def || A.AddressTaken.count(Def) || !A.States.count(Def))
            return true;
          FnState &CS = *A.States[Def];
          unsigned NP = std::min(CE->getNumArgs(), Def->getNumParams());
          for (unsigned I = 0; I < NP; ++I) {
            const ParmVarDecl *PV = Def->getParamDecl(I);
            std::optional<Range> R = A.rangeOf(CE->getArg(I), St, CE);
            auto It = CS.SiteRanges.find(PV);
            if (It == CS.SiteRanges.end())
              CS.SiteRanges[PV] = R;
            else
              It->second = join(It->second, R);
          }
          return true;
        }
      } Vis(*this, St);
      Vis.TraverseStmt(FD->getBody());
    }
    for (const FunctionDecl *FD : Fns) {
      FnState &St = *States[FD];
      if (St.Entry || AddressTaken.count(FD))
        continue;
      for (auto &KV : St.SiteRanges)
        if (KV.second)
          St.ParamRanges[KV.first] = *KV.second;
        else
          St.ParamRanges.erase(KV.first);
    }
  }
}

void Analysis::addEntry(const FunctionDecl *FD, std::string Kind,
                        llvm::ArrayRef<ParamSeed> Params, const OpsInfo *Ops,
                        unsigned AddrParam) {
  if (!FD || !States.count(FD) || States[FD]->ExcludedSink)
    return;
  auto &E = Entries[FD];
  if (!E) {
    E = std::make_unique<EntryInfo>();
    E->Kind = std::move(Kind);
    E->Ops = Ops;
    E->AddrParam = AddrParam;
    E->Params.append(Params.begin(), Params.end());
  } else if (E->Ops && Ops && E->Ops != Ops) {
    E->Ops = nullptr;
  }
}

static uint64_t opsSubField(const InitListExpr *Ops, StringRef Sub,
                            StringRef Field, const ASTContext &Ctx) {
  const InitListExpr *S = semanticInit(fieldInit(Ops, Sub));
  if (!S)
    return 0;
  return constVal(fieldInit(S, Field), Ctx).value_or(0);
}

void Analysis::readOps(const VarDecl *VD, const InitListExpr *ILE) {
  auto &OI = OpsByVar[VD];
  if (!OI)
    OI = std::make_unique<OpsInfo>();
  OI->ImplMin = opsSubField(ILE, "impl", "min_access_size", Ctx);
  OI->ImplMax = opsSubField(ILE, "impl", "max_access_size", Ctx);
  OI->ValidMin = opsSubField(ILE, "valid", "min_access_size", Ctx);
  OI->ValidMax = opsSubField(ILE, "valid", "max_access_size", Ctx);
}

void Analysis::readPortio(const InitListExpr *ILE) {
  if (const FunctionDecl *R = refFunc(fieldInit(ILE, "read")))
    addEntry(R, "port I/O read handler",
             {ParamSeed{1, R_Addr, "port I/O address", std::nullopt}},
             nullptr, 1);
  if (const FunctionDecl *W = refFunc(fieldInit(ILE, "write")))
    addEntry(W, "port I/O write handler",
             {ParamSeed{1, R_Addr, "port I/O address", std::nullopt},
              ParamSeed{2, R_Value, "port I/O write value", std::nullopt}},
             nullptr, 1);
}

void Analysis::readNetInfo(const VarDecl *VD, const InitListExpr *ILE) {
  for (StringRef F : {"receive", "receive_raw"})
    if (const FunctionDecl *R = refFunc(fieldInit(ILE, F)))
      addEntry(R, ("NetClientInfo '" + VD->getName() + "' " + F).str(),
               {ParamSeed{1, R_Network, "received network packet",
                          std::nullopt},
                ParamSeed{2, R_Network, "received packet length",
                          std::nullopt}},
               nullptr, ~0u);
  if (const FunctionDecl *R = refFunc(fieldInit(ILE, "receive_iov")))
    addEntry(R, ("NetClientInfo '" + VD->getName() + "' receive_iov").str(),
             {ParamSeed{1, R_Network, "received network packet",
                        std::nullopt},
              ParamSeed{2, R_Network, "received iovec count", std::nullopt}},
             nullptr, ~0u);
}

void Analysis::readRecordInit(const VarDecl *VD, const InitListExpr *ILE) {
  const RecordDecl *RD = ILE->getType()->getAsRecordDecl();
  if (recordNamed(RD, "MemoryRegionOps")) {
    readOps(VD, ILE);
    const OpsInfo *OI = OpsByVar[VD].get();
    std::string N = VD->getName().str();
    Range AS = OI->accessSize();
    for (StringRef F : {"read", "read_with_attrs"})
      if (const FunctionDecl *R = refFunc(fieldInit(ILE, F)))
        addEntry(R, "MemoryRegionOps '" + N + "' read handler",
                 {ParamSeed{1, R_Addr, "guest MMIO address", std::nullopt},
                  ParamSeed{F == "read" ? 2u : 3u, R_AccessSize,
                            "guest access size", AS}},
                 OI, 1);
    for (StringRef F : {"write", "write_with_attrs"})
      if (const FunctionDecl *W = refFunc(fieldInit(ILE, F)))
        addEntry(W, "MemoryRegionOps '" + N + "' write handler",
                 {ParamSeed{1, R_Addr, "guest MMIO address", std::nullopt},
                  ParamSeed{2, R_Value, "guest MMIO write value",
                            std::nullopt},
                  ParamSeed{3, R_AccessSize, "guest access size", AS}},
                 OI, 1);
    return;
  }
  if (recordNamed(RD, "MemoryRegionPortio")) {
    readPortio(ILE);
    return;
  }
  if (recordNamed(RD, "NetClientInfo")) {
    readNetInfo(VD, ILE);
    return;
  }
  if (recordNamed(RD, "SCSIReqOps")) {
    if (const FunctionDecl *F = refFunc(fieldInit(ILE, "send_command")))
      addEntry(F, "SCSIReqOps '" + VD->getName().str() + "' send_command",
               {ParamSeed{1, R_Value, "guest SCSI CDB", std::nullopt}},
               nullptr, ~0u);
    return;
  }
}

void Analysis::collectEntries(const TranslationUnitDecl *TU) {
  if (isClientOnlyTU())
    return;

  if (isSharedNetParserTU()) {
    for (const FunctionDecl *FD : Fns) {
      if (!FD->isExternallyVisible())
        continue;
      llvm::SmallVector<ParamSeed, 4> Seeds;
      for (unsigned I = 0; I < FD->getNumParams(); ++I) {
        QualType PT = FD->getParamDecl(I)->getType();
        if (PT->isPointerType() || PT->isIntegerType())
          Seeds.push_back(ParamSeed{I, R_Network, "network packet argument",
                                    std::nullopt});
      }
      if (!Seeds.empty())
        addEntry(FD, "shared network packet parser", Seeds, nullptr, ~0u);
    }
  }

  class V : public DynamicRecursiveASTVisitor {
  public:
    Analysis &A;
    explicit V(Analysis &A) : A(A) {}

    void array(const VarDecl *VD, const InitListExpr *ILE) {
      for (const Expr *E : ILE->inits())
        if (const InitListExpr *Sub = semanticInit(E)) {
          if (Sub->getType()->isArrayType())
            array(VD, Sub);
          else
            A.readRecordInit(VD, Sub);
        }
    }

    bool VisitVarDecl(VarDecl *VD) override {
      if (!VD->hasInit())
        return true;
      const InitListExpr *ILE = semanticInit(VD->getInit());
      if (!ILE)
        return true;
      if (ILE->getType()->isArrayType())
        array(VD, ILE);
      else
        A.readRecordInit(VD, ILE);
      return true;
    }

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (BO->getOpcode() != BO_Assign)
        return true;
      const auto *ME = dyn_cast<MemberExpr>(stripAllCasts(BO->getLHS()));
      if (!ME)
        return true;
      const FunctionDecl *F = refFunc(BO->getRHS());
      if (!F)
        return true;
      StringRef M = ME->getMemberDecl()->getName();
      if (M == "config_write")
        A.addEntry(F, "PCI config-space write handler",
                   {ParamSeed{1, R_Config, "guest PCI config address",
                              Range{0, 4095}},
                    ParamSeed{2, R_Config, "guest PCI config value",
                              std::nullopt},
                    ParamSeed{3, R_AccessSize, "guest config access length",
                              Range{1, 4}}},
                   nullptr, ~0u);
      else if (M == "config_read")
        A.addEntry(F, "PCI config-space read handler",
                   {ParamSeed{1, R_Config, "guest PCI config address",
                              Range{0, 4095}},
                    ParamSeed{2, R_AccessSize, "guest config access length",
                              Range{1, 4}}},
                   nullptr, ~0u);
      else if (M == "handle_control")
        A.addEntry(F, "USB handle_control",
                   {ParamSeed{2, R_Value, "guest USB setup request",
                              Range{0, 0xffff}},
                    ParamSeed{3, R_Value, "guest USB setup wValue",
                              Range{0, 0xffff}},
                    ParamSeed{4, R_Value, "guest USB setup wIndex",
                              Range{0, 0xffff}},
                    ParamSeed{5, R_Value, "guest USB setup wLength",
                              Range{0, 0xffff}},
                    ParamSeed{6, R_Value, "guest USB control data",
                              std::nullopt}},
                   nullptr, ~0u);
      else if (M == "handle_data")
        A.addEntry(F, "USB handle_data", {}, nullptr, ~0u);
      else if (M == "send_command")
        A.addEntry(F, "SCSI send_command",
                   {ParamSeed{1, R_Value, "guest SCSI CDB", std::nullopt}},
                   nullptr, ~0u);
      else if (M == "receive_iov") {
        if (const RecordDecl *RD =
                ME->getBase()->getType()->getPointeeType()->getAsRecordDecl())
          if (recordNamed(RD, "NetFilterClass"))
            A.addEntry(F, "NetFilterClass receive_iov",
                       {ParamSeed{3, R_Network, "received network iovec",
                                  std::nullopt},
                        ParamSeed{4, R_Network, "received iovec count",
                                  std::nullopt}},
                       nullptr, ~0u);
      } else if (M == "bdrv_open" || M == "bdrv_co_open" ||
                 M == "bdrv_file_open") {
        A.addEntry(F, "block format open handler", {}, nullptr, ~0u);
      }
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      if ((N == "memory_region_init_io" ||
           N == "memory_region_init_rom_device") &&
          CE->getNumArgs() >= 6) {
        if (const VarDecl *OV = refVar(CE->getArg(2))) {
          auto &OI = A.OpsByVar[OV];
          if (!OI)
            OI = std::make_unique<OpsInfo>();
          std::optional<uint64_t> S = constVal(CE->getArg(5), A.Ctx);
          if (!S)
            OI->SizeUnknown = true;
          else if (!OI->RegionSize || *OI->RegionSize < *S)
            OI->RegionSize = S;
        }
      }
      if (N == "vnc_read_when" && CE->getNumArgs() >= 2)
        if (const FunctionDecl *H = refFunc(CE->getArg(1)))
          A.addEntry(H, "VNC client message handler",
                     {ParamSeed{1, R_Protocol, "VNC client message data",
                                std::nullopt},
                      ParamSeed{2, R_Protocol, "VNC client message length",
                                std::nullopt}},
                     nullptr, ~0u);
      if (N == "virtio_add_queue" && CE->getNumArgs() >= 3)
        if (const FunctionDecl *H = refFunc(CE->getArg(2)))
          A.addEntry(H,
                     A.isVirtioGpuTU() ? "virtio-gpu guest-user virtqueue"
                                       : "virtqueue handler",
                     {}, nullptr, ~0u);
      return true;
    }
  } Vis(*this);
  Vis.TraverseDecl(const_cast<TranslationUnitDecl *>(TU));

  for (auto &KV : Entries) {
    FnState &St = *States[KV.first];
    St.Entry = KV.second.get();
    for (const ParamSeed &P : KV.second->Params) {
      if (P.Index >= KV.first->getNumParams())
        continue;
      const ParmVarDecl *PV = KV.first->getParamDecl(P.Index);
      Taint T{P.Rank, std::string(P.What) + " of '" +
                          KV.first->getName().str() + "' (" +
                          KV.second->Kind + ")"};
      taintVar(St, PV, T);
      std::optional<Range> R = P.R;
      if (P.Index == KV.second->AddrParam && KV.second->Ops &&
          KV.second->Ops->RegionSize && !KV.second->Ops->SizeUnknown &&
          *KV.second->Ops->RegionSize > 0)
        R = Range{0, *KV.second->Ops->RegionSize - 1};
      if (R)
        St.ParamRanges[PV] = *R;
    }
  }
}

void Analysis::taintVar(FnState &St, const VarDecl *VD, const Taint &T) {
  if (!VD || !T)
    return;
  auto It = St.Vars.find(VD);
  if (It == St.Vars.end() || better(T, It->second)) {
    St.Vars[VD] = T;
    Changed = true;
  }
}

static bool isUntrustedReadOut(StringRef N, unsigned &OutArg, unsigned &Rk,
                               bool IsVirtioGpu, bool IsProtoServer) {
  Rk = IsVirtioGpu ? R_GuestUser : R_DMA;
  OutArg = llvm::StringSwitch<unsigned>(N)
               .Case("dma_memory_read", 2)
               .Case("pci_dma_read", 2)
               .Case("address_space_read", 3)
               .Case("address_space_read_full", 3)
               .Case("cpu_physical_memory_read", 1)
               .Case("iov_to_buf", 3)
               .Case("iov_to_buf_full", 3)
               .Case("qemu_iovec_to_buf", 2)
               .Case("usb_packet_copy", 1)
               .Default(~0u);
  if (OutArg != ~0u)
    return true;
  if (N.starts_with("ld") && (N.ends_with("_dma") || N.ends_with("_pci_dma"))) {
    OutArg = 2;
    return true;
  }
  // Part 2.2: image-file reads in block format drivers.
  OutArg = llvm::StringSwitch<unsigned>(N)
               .Case("bdrv_pread", 3)
               .Case("bdrv_co_pread", 3)
               .Case("bdrv_co_preadv", 3)
               .Case("blk_pread", 3)
               .Case("blk_co_pread", 3)
               .Default(~0u);
  if (OutArg != ~0u) {
    Rk = R_ImageFile;
    return true;
  }
  // Part 2.2: protocol-client reads in protocol server TUs.
  if (IsProtoServer) {
    OutArg = llvm::StringSwitch<unsigned>(N)
                 .Case("nbd_read", 1)
                 .Case("nbd_read16", 1)
                 .Case("nbd_read32", 1)
                 .Case("nbd_read64", 1)
                 .Case("nbd_opt_read", 1)
                 .Case("qio_channel_read", 1)
                 .Case("qio_channel_read_all", 1)
                 .Case("qio_channel_readv_all", 1)
                 .Case("qio_channel_read_all_eof", 1)
                 .Default(~0u);
    if (OutArg != ~0u) {
      Rk = R_Protocol;
      return true;
    }
  }
  return false;
}

static bool isDmaLoadValue(StringRef N) {
  if (N.starts_with("address_space_ld") || N.starts_with("virtio_ld"))
    return true;
  if (N.starts_with("ld") && (N.ends_with("_phys") || N.ends_with("_p")))
    return true;
  return false;
}

Taint Analysis::taintOf(const Stmt *S, FnState &St, unsigned Depth) {
  Taint Best;
  if (!S || Depth > 64)
    return Best;
  auto Consider = [&](const Taint &T) {
    if (better(T, Best))
      Best = T;
  };
  if (const auto *DRE = dyn_cast<DeclRefExpr>(S)) {
    if (const auto *VD = dyn_cast<VarDecl>(DRE->getDecl())) {
      auto It = St.Vars.find(VD);
      if (It != St.Vars.end())
        Consider(It->second);
    }
    return Best;
  }
  if (const auto *ME = dyn_cast<MemberExpr>(S)) {
    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
      if (const RecordDecl *RD = FD->getParent())
        if (recordNamed(RD, "SCSICommand") &&
            (FD->getName() == "buf" || FD->getName() == "xfer" ||
             FD->getName() == "lba"))
          Consider(Taint{R_Value, "guest SCSI CDB field '" +
                                      FD->getName().str() + "'"});
    }
    if (!ME->isArrow()) {
      Consider(taintOf(ME->getBase(), St, Depth + 1));
    } else {
      QualType BT = ME->getBase()->getType();
      if (BT->isPointerType())
        if (const RecordDecl *RD = BT->getPointeeType()->getAsRecordDecl())
          if (recordIsWireStruct(RD))
            Consider(taintOf(ME->getBase(), St, Depth + 1));
    }
    return Best;
  }
  if (const auto *CE = dyn_cast<CallExpr>(S)) {
    StringRef N = calleeName(CE);
    if (N.starts_with("trace_"))
      return Best;
    if (isDmaLoadValue(N)) {
      if (N.ends_with("_p")) {
        // Endianness pointer load ld*_p(buf) / virtio_ld*_p(vdev, buf) only
        // taints when its source buffer argument is already tainted.
        for (const Expr *Arg : CE->arguments())
          Consider(taintOf(Arg, St, Depth + 1));
        return Best;
      }
      unsigned Rk = isVirtioGpuTU() ? R_GuestUser : R_DMA;
      Consider(Taint{Rk, "guest memory read by " + N.str() + "()"});
    }
  }
  if (isa<UnaryExprOrTypeTraitExpr>(S))
    return Best;
  for (const Stmt *C : S->children())
    Consider(taintOf(C, St, Depth + 1));
  return Best;
}

void Analysis::storeInto(FnState &St, const Expr *LHS, const Taint &T,
                         const Expr *RHS) {
  Target Tg = targetOf(LHS);
  if (Tg.Var)
    taintVar(St, Tg.Var, T);
  if (Tg.Field) {
    std::optional<Range> R =
        RHS ? meet(rangeOf(RHS, St, RHS), typeRange(Tg.Field->getType(), Ctx))
            : typeRange(Tg.Field->getType(), Ctx);
    auto It = FieldRanges.find(Tg.Field);
    if (It == FieldRanges.end())
      FieldRanges[Tg.Field] = R;
    else
      It->second = join(It->second, R);
  }
}

void Analysis::propagateFunction(FnState &St) {
  if (St.ExcludedSink || isClientOnlyTU())
    return;
  class V : public DynamicRecursiveASTVisitor {
  public:
    Analysis &A;
    FnState &St;
    V(Analysis &A, FnState &St) : A(A), St(St) {}

    bool VisitVarDecl(VarDecl *VD) override {
      if (VD->hasLocalStorage() && VD->hasInit())
        if (Taint T = A.taintOf(VD->getInit(), St))
          A.taintVar(St, VD, T);
      return true;
    }
    bool VisitBinaryOperator(BinaryOperator *BO) override {
      if (!BO->isAssignmentOp())
        return true;
      Taint T = A.taintOf(BO->getRHS(), St);
      if (BO->isCompoundAssignmentOp())
        if (Taint L = A.taintOf(BO->getLHS(), St))
          if (better(L, T))
            T = L;
      A.storeInto(St, BO->getLHS(), T,
                  BO->getOpcode() == BO_Assign ? BO->getRHS() : nullptr);
      return true;
    }
    bool VisitCallExpr(CallExpr *CE) override {
      StringRef N = calleeName(CE);
      unsigned Out = ~0u, Rk = R_DMA;
      if (isUntrustedReadOut(N, Out, Rk, A.isVirtioGpuTU(),
                             A.isProtocolServerTU()) &&
          Out < CE->getNumArgs()) {
        std::string Desc =
            (Rk == R_ImageFile
                 ? "image data read by "
                 : (Rk == R_Protocol ? "protocol client data read by "
                                     : "guest memory read by ")) +
            N.str() + "()";
        Taint T{Rk, std::move(Desc)};
        Target Tg = targetOf(CE->getArg(Out));
        if (Tg.Var) {
          A.taintVar(St, Tg.Var, T);
          A.GuestReachable.insert(St.FD);
        }
        if (Tg.Field)
          A.FieldRanges[Tg.Field] = std::nullopt;
      }
      if ((N == "memcpy" || N == "memmove") && CE->getNumArgs() == 3)
        if (Taint T = A.taintOf(CE->getArg(1), St))
          A.storeInto(St, CE->getArg(0), T, nullptr);
      if (const FunctionDecl *Callee = CE->getDirectCallee())
        if (const FunctionDecl *Def = Callee->getDefinition()) {
          auto It = A.States.find(Def);
          if (It != A.States.end() && !It->second->ExcludedSink) {
            FnState &CS = *It->second;
            unsigned NP = std::min(CE->getNumArgs(), Def->getNumParams());
            for (unsigned I = 0; I < NP; ++I) {
              Taint T = A.taintOf(CE->getArg(I), St);
              if (!T)
                continue;
              const ParmVarDecl *PV = Def->getParamDecl(I);
              A.taintVar(CS, PV, T);
            }
          }
        }
      return true;
    }
  } Vis(*this, St);
  Vis.TraverseStmt(St.FD->getBody());
}

void Analysis::computeReachability() {
  llvm::SmallVector<const FunctionDecl *, 32> Work;
  for (auto &KV : Entries)
    if (GuestReachable.insert(KV.first).second)
      Work.push_back(KV.first);
  for (const FunctionDecl *F : GuestReachable)
    Work.push_back(F);
  while (!Work.empty()) {
    const FunctionDecl *F = Work.pop_back_val();
    for (const FunctionDecl *C : Callees[F])
      if (!States[C]->ExcludedSink && GuestReachable.insert(C).second)
        Work.push_back(C);
  }
}

bool Analysis::exitsUnconditionally(const Stmt *S) {
  if (!S)
    return false;
  if (isa<ReturnStmt, GotoStmt, BreakStmt, ContinueStmt>(S))
    return true;
  if (const auto *CS = dyn_cast<CompoundStmt>(S)) {
    for (const Stmt *C : CS->body())
      if (exitsUnconditionally(C))
        return true;
    return false;
  }
  if (const auto *IS = dyn_cast<IfStmt>(S))
    return IS->getElse() && exitsUnconditionally(IS->getThen()) &&
           exitsUnconditionally(IS->getElse());
  if (const auto *CE = dyn_cast<CallExpr>(S))
    if (const FunctionDecl *FD = CE->getDirectCallee())
      return FD->isNoReturn();
  return false;
}

std::optional<Range> Analysis::guardRange(const VarDecl *VD, FnState &St,
                                          const Stmt *At) {
  std::optional<Range> Out;
  auto Refine = [&](const Expr *Cond, bool CondHoldsAtUse) {
    llvm::SmallVector<const Expr *, 4> Terms;
    const Expr *C = stripAllCasts(Cond);
    std::function<void(const Expr *)> Split = [&](const Expr *E) {
      E = stripAllCasts(E);
      if (const auto *BO = dyn_cast<BinaryOperator>(E))
        if ((!CondHoldsAtUse && BO->getOpcode() == BO_LOr) ||
            (CondHoldsAtUse && BO->getOpcode() == BO_LAnd)) {
          Split(BO->getLHS());
          Split(BO->getRHS());
          return;
        }
      Terms.push_back(E);
    };
    Split(C);
    for (const Expr *T : Terms) {
      if (const auto *UO = dyn_cast<UnaryOperator>(T))
        if (UO->getOpcode() == UO_LNot && refVar(UO->getSubExpr()) == VD &&
            !CondHoldsAtUse)
          Out = meet(Out, Range{1, UINT64_MAX});
      if (refVar(T) == VD && !isa<UnaryOperator>(T) && CondHoldsAtUse)
        Out = meet(Out, Range{1, UINT64_MAX});
      const auto *BO = dyn_cast<BinaryOperator>(T);
      if (!BO || !BO->isComparisonOp())
        continue;
      BinaryOperatorKind Op = BO->getOpcode();
      const Expr *L = BO->getLHS(), *R = BO->getRHS();
      if (refVar(R) == VD && !refVar(L)) {
        std::swap(L, R);
        Op = BinaryOperator::reverseComparisonOp(Op);
      }
      if (refVar(L) != VD)
        continue;
      std::optional<uint64_t> K = constVal(R, Ctx);
      if (!K)
        continue;
      if (!CondHoldsAtUse)
        Op = BinaryOperator::negateComparisonOp(Op);
      std::optional<Range> New;
      if (Op == BO_NE && *K == 0)
        New = Range{1, UINT64_MAX};
      else if (Op == BO_GT)
        New = Range{*K + 1, UINT64_MAX};
      else if (Op == BO_GE)
        New = Range{*K, UINT64_MAX};
      else if (Op == BO_LT && *K > 0)
        New = Range{0, *K - 1};
      else if (Op == BO_LE)
        New = Range{0, *K};
      else if (Op == BO_EQ)
        New = Range{*K, *K};
      if (New)
        Out = meet(Out, New);
    }
  };

  const Stmt *Child = At;
  for (const Stmt *P = St.PM->getParent(At); P;
       Child = P, P = St.PM->getParent(P)) {
    if (const auto *IS = dyn_cast<IfStmt>(P)) {
      if (Child == IS->getThen())
        Refine(IS->getCond(), true);
      else if (Child == IS->getElse())
        Refine(IS->getCond(), false);
    }
    if (const auto *CS = dyn_cast<CompoundStmt>(P))
      for (const Stmt *S : CS->body()) {
        if (S == Child)
          break;
        if (const auto *IS = dyn_cast<IfStmt>(S))
          if (!IS->getElse() && exitsUnconditionally(IS->getThen()))
            Refine(IS->getCond(), false);
      }
  }
  return Out;
}

std::optional<Range> Analysis::rangeOf(const Expr *E, FnState &St,
                                       const Stmt *At, unsigned Depth) {
  if (!E || Depth > 12)
    return std::nullopt;
  E = strip(E);
  if (std::optional<uint64_t> K = constVal(E, Ctx))
    return Range{*K, *K};

  if (const auto *SE = dyn_cast<StmtExpr>(E)) {
    const CompoundStmt *CS = SE->getSubStmt();
    if (CS && !CS->body_empty())
      if (const auto *Last = dyn_cast<Expr>(CS->body_back()))
        return rangeOf(Last, St, At, Depth + 1);
  }

  if (const auto *CE = dyn_cast<CastExpr>(E)) {
    std::optional<Range> Sub = rangeOf(CE->getSubExpr(), St, At, Depth + 1);
    if (CE->getCastKind() == CK_LValueToRValue || CE->getCastKind() == CK_NoOp)
      return Sub;
    std::optional<Range> TR = typeRange(CE->getType(), Ctx);
    if (!TR)
      return CE->getType()->isUnsignedIntegerType() ? Sub : std::nullopt;
    if (Sub && Sub->Hi <= TR->Hi)
      return Sub;
    return TR;
  }

  if (const auto *BO = dyn_cast<BinaryOperator>(E)) {
    std::optional<Range> L = rangeOf(BO->getLHS(), St, At, Depth + 1);
    std::optional<Range> R = rangeOf(BO->getRHS(), St, At, Depth + 1);
    std::optional<uint64_t> RK = constVal(BO->getRHS(), Ctx);
    std::optional<uint64_t> LK = constVal(BO->getLHS(), Ctx);
    switch (BO->getOpcode()) {
    case BO_And: {
      std::optional<Range> Out;
      if (RK)
        Out = Range{0, *RK};
      if (LK)
        Out = meet(Out, Range{0, *LK});
      if (L)
        Out = meet(Out, Range{0, L->Hi});
      if (R)
        Out = meet(Out, Range{0, R->Hi});
      return Out;
    }
    case BO_Or: {
      uint64_t Lo = 0;
      if (L)
        Lo = std::max(Lo, L->Lo);
      if (R)
        Lo = std::max(Lo, R->Lo);
      uint64_t Hi = UINT64_MAX;
      if (L && R && L->Hi < (uint64_t(1) << 62) && R->Hi < (uint64_t(1) << 62)) {
        uint64_t M = std::max(L->Hi, R->Hi), P = 1;
        while (P <= M)
          P <<= 1;
        Hi = P - 1;
      }
      if (Lo == 0 && Hi == UINT64_MAX)
        return std::nullopt;
      return Range{Lo, Hi};
    }
    case BO_Shl:
      if (LK && *LK >= 1) {
        if (R && R->Hi < 63)
          return Range{*LK << R->Lo, *LK << R->Hi};
        return Range{1, UINT64_MAX};
      }
      return std::nullopt;
    case BO_Rem:
      if (RK && *RK > 0 && BO->getType()->isUnsignedIntegerType())
        return Range{0, *RK - 1};
      if (RK && *RK > 0 && L)
        return Range{0, std::min(L->Hi, *RK - 1)};
      return std::nullopt;
    case BO_Shr:
      if (RK && *RK < 64) {
        std::optional<Range> Base =
            L ? L : typeRange(BO->getLHS()->getType(), Ctx);
        if (Base)
          return Range{Base->Lo >> *RK, Base->Hi >> *RK};
      }
      return std::nullopt;
    case BO_Div:
      if (RK && *RK > 0 && L)
        return Range{L->Lo / *RK, L->Hi / *RK};
      return std::nullopt;
    case BO_Add:
      if (L && R && L->Hi <= UINT32_MAX && R->Hi <= UINT32_MAX)
        return Range{L->Lo + R->Lo, L->Hi + R->Hi};
      if ((L && L->Lo >= 1 && R && BO->getType()->isUnsignedIntegerType()) ||
          (R && R->Lo >= 1 && L && BO->getType()->isUnsignedIntegerType()))
        return Range{1, UINT64_MAX};
      return std::nullopt;
    case BO_Mul:
      if (L && R && L->Hi <= UINT32_MAX && R->Hi <= UINT32_MAX)
        return Range{L->Lo * R->Lo, L->Hi * R->Hi};
      if (L && R && L->Lo >= 1 && R->Lo >= 1)
        return Range{1, UINT64_MAX};
      return std::nullopt;
    case BO_Sub:
      if (L && R && L->Lo >= R->Hi)
        return Range{L->Lo - R->Hi, L->Hi - R->Lo};
      return std::nullopt;
    case BO_Comma:
      return R;
    default:
      if (BO->isComparisonOp() || BO->isLogicalOp())
        return Range{0, 1};
      return std::nullopt;
    }
  }

  if (const auto *CO = dyn_cast<ConditionalOperator>(E)) {
    std::optional<Range> TR = rangeOf(CO->getTrueExpr(), St, At, Depth + 1);
    std::optional<Range> FR = rangeOf(CO->getFalseExpr(), St, At, Depth + 1);
    // Recognize MAX(a, b): (a > b ? a : b) has lower bound max(a.Lo, b.Lo).
    if (const auto *CB = dyn_cast<BinaryOperator>(stripAllCasts(CO->getCond()))) {
      if ((CB->getOpcode() == BO_GT || CB->getOpcode() == BO_GE) &&
          sameExpr(CB->getLHS(), CO->getTrueExpr(), Ctx) &&
          sameExpr(CB->getRHS(), CO->getFalseExpr(), Ctx)) {
        uint64_t Lo = std::max(TR ? TR->Lo : 0, FR ? FR->Lo : 0);
        uint64_t Hi = (TR && FR) ? std::max(TR->Hi, FR->Hi) : UINT64_MAX;
        if (Lo > 0 || Hi < UINT64_MAX)
          return Range{Lo, Hi};
      }
    }
    return join(TR, FR);
  }

  if (const auto *Call = dyn_cast<CallExpr>(E)) {
    StringRef N = calleeName(Call);
    if ((N == "extract8" || N == "extract16" || N == "extract32" ||
         N == "extract64") &&
        Call->getNumArgs() == 3)
      if (std::optional<uint64_t> Len = constVal(Call->getArg(2), Ctx))
        if (*Len < 64)
          return Range{0, (uint64_t(1) << *Len) - 1};
    if (N == "ctz32" || N == "clz32" || N == "ctpop32")
      return Range{0, 32};
    if (N == "ctz64" || N == "clz64" || N == "ctpop64")
      return Range{0, 64};
    if (N == "qemu_ram_pagesize" || N == "qemu_ram_pagesize_largest" ||
        N == "qemu_real_host_page_size" || N == "qemu_target_page_size" ||
        N == "getpagesize")
      return Range{4096, uint64_t(1) << 30};
    if (const FunctionDecl *Callee = Call->getDirectCallee())
      if (const FunctionDecl *Def = Callee->getDefinition())
        if (auto It = States.find(Def);
            It != States.end() && It->second->ReturnRange)
          return It->second->ReturnRange;
    return typeRange(Call->getType(), Ctx);
  }

  if (const auto *DRE = dyn_cast<DeclRefExpr>(E)) {
    const auto *VD = dyn_cast<VarDecl>(DRE->getDecl());
    if (!VD)
      return std::nullopt;
    std::optional<Range> Out = typeRange(VD->getType(), Ctx);
    auto PR = St.ParamRanges.find(VD);
    if (PR != St.ParamRanges.end())
      Out = meet(Out, PR->second);
    if (VD->hasLocalStorage() && !isa<ParmVarDecl>(VD) && VD->hasInit() &&
        St.ExtraDefs.lookup(VD) == 0)
      Out = meet(Out, rangeOf(VD->getInit(), St, At, Depth + 1));
    if (At && (isa<ParmVarDecl>(VD) || St.ExtraDefs.lookup(VD) == 0))
      Out = meet(Out, guardRange(VD, St, At));
    return Out;
  }

  if (const auto *ME = dyn_cast<MemberExpr>(E)) {
    std::optional<Range> Out = typeRange(ME->getType(), Ctx);
    if (const auto *FD = dyn_cast<FieldDecl>(ME->getMemberDecl())) {
      auto It = FieldRanges.find(FD);
      if (It != FieldRanges.end() && It->second)
        Out = meet(Out, It->second);
    }
    return Out;
  }

  return typeRange(E->getType(), Ctx);
}

bool Analysis::provablyTrue(const Expr *C, FnState &St, const Stmt *At) {
  C = stripAllCasts(C);
  if (!C)
    return false;
  if (const auto *CE = dyn_cast<CallExpr>(C))
    if (CE->getBuiltinCallee() == Builtin::BI__builtin_expect &&
        CE->getNumArgs() == 2)
      return provablyTrue(CE->getArg(0), St, At);
  if (const auto *UO = dyn_cast<UnaryOperator>(C))
    if (UO->getOpcode() == UO_LNot)
      if (const auto *UO2 =
              dyn_cast<UnaryOperator>(stripAllCasts(UO->getSubExpr())))
        if (UO2->getOpcode() == UO_LNot)
          return provablyTrue(UO2->getSubExpr(), St, At);
  if (const auto *SE = dyn_cast<StmtExpr>(C))
    for (const Stmt *S : SE->getSubStmt()->body())
      if (const auto *IS = dyn_cast<IfStmt>(S))
        return provablyTrue(IS->getCond(), St, At);
  const auto *BO = dyn_cast<BinaryOperator>(C);
  if (!BO)
    return false;
  if (BO->getOpcode() == BO_LAnd)
    return provablyTrue(BO->getLHS(), St, At) &&
           provablyTrue(BO->getRHS(), St, At);
  if (BO->getOpcode() == BO_LOr)
    return provablyTrue(BO->getLHS(), St, At) ||
           provablyTrue(BO->getRHS(), St, At);
  if (!BO->isComparisonOp())
    return false;
  std::optional<Range> L = rangeOf(BO->getLHS(), St, At);
  std::optional<Range> R = rangeOf(BO->getRHS(), St, At);
  if (!L || !R)
    return false;
  switch (BO->getOpcode()) {
  case BO_LT:
    return L->Hi < R->Lo;
  case BO_LE:
    return L->Hi <= R->Lo;
  case BO_GT:
    return L->Lo > R->Hi;
  case BO_GE:
    return L->Lo >= R->Hi;
  case BO_EQ:
    return L->Lo == L->Hi && R->Lo == R->Hi && L->Lo == R->Lo;
  case BO_NE:
    return L->Hi < R->Lo || R->Hi < L->Lo;
  default:
    return false;
  }
}

bool Analysis::precededByInverseGuard(const Expr *Cond, FnState &St,
                                      const Stmt *At) {
  const auto *A = dyn_cast<BinaryOperator>(stripAllCasts(Cond));
  if (!A || !A->isComparisonOp())
    return false;
  auto Matches = [&](const Expr *G) {
    const auto *B = dyn_cast<BinaryOperator>(stripAllCasts(G));
    if (!B || !B->isComparisonOp())
      return false;
    BinaryOperatorKind Want =
        BinaryOperator::negateComparisonOp(A->getOpcode());
    if (B->getOpcode() == Want && sameExpr(A->getLHS(), B->getLHS(), Ctx) &&
        sameExpr(A->getRHS(), B->getRHS(), Ctx))
      return true;
    if (B->getOpcode() == BinaryOperator::reverseComparisonOp(Want) &&
        sameExpr(A->getLHS(), B->getRHS(), Ctx) &&
        sameExpr(A->getRHS(), B->getLHS(), Ctx))
      return true;
    return false;
  };
  const Stmt *Child = At;
  for (const Stmt *P = St.PM->getParent(At); P;
       Child = P, P = St.PM->getParent(P)) {
    if (const auto *CS = dyn_cast<CompoundStmt>(P))
      for (const Stmt *S : CS->body()) {
        if (S == Child)
          break;
        if (const auto *IS = dyn_cast<IfStmt>(S))
          if (!IS->getElse() && exitsUnconditionally(IS->getThen())) {
            llvm::SmallVector<const Expr *, 4> Terms{IS->getCond()};
            while (!Terms.empty()) {
              const Expr *T = stripAllCasts(Terms.pop_back_val());
              if (const auto *L = dyn_cast<BinaryOperator>(T))
                if (L->getOpcode() == BO_LOr) {
                  Terms.push_back(L->getLHS());
                  Terms.push_back(L->getRHS());
                  continue;
                }
              if (Matches(T))
                return true;
            }
          }
      }
  }
  return false;
}

enum class SinkKind { None, Assert, NotReached, Abort, HwError, Exit };

SinkKind sinkKind(const CallExpr *CE) {
  StringRef N = calleeName(CE);
  if (N == "__assert_fail" || N == "__assert_rtn" || N == "__assert")
    return SinkKind::Assert;
  if (N == "g_assertion_message_expr") {
    if (CE->getNumArgs() == 5 &&
        CE->getArg(4)->IgnoreParenCasts()->isNullPointerConstant(
            CE->getDirectCallee()->getASTContext(),
            Expr::NPC_ValueDependentIsNotNull))
      return SinkKind::NotReached;
    return SinkKind::Assert;
  }
  if (N.starts_with("g_assertion_message"))
    return SinkKind::Assert;
  if (N == "abort")
    return SinkKind::Abort;
  if (N == "hw_error")
    return SinkKind::HwError;
  if (N == "exit" || N == "_exit")
    return SinkKind::Exit;
  return SinkKind::None;
}

const char *sinkWord(SinkKind K) {
  switch (K) {
  case SinkKind::Assert:
    return "assertion";
  case SinkKind::NotReached:
    return "g_assert_not_reached()";
  case SinkKind::Abort:
    return "abort()";
  case SinkKind::HwError:
    return "hw_error()";
  case SinkKind::Exit:
    return "exit()";
  default:
    return "abort";
  }
}

static std::string rankSuffix(unsigned R, StringRef SinkTag) {
  unsigned Score = attackerWeight(R) * 2;
  return " [rank " + std::to_string(R) + " " + attackerClass(R) +
         " sink=" + SinkTag.str() + " score=" + std::to_string(Score) + "]";
}

bool emptyStmt(const Stmt *S) {
  if (!S || isa<NullStmt>(S))
    return true;
  if (const auto *CS = dyn_cast<CompoundStmt>(S))
    return CS->body_empty();
  return false;
}

struct CaseLabels {
  bool HasDefault = false;
  llvm::SmallVector<std::pair<uint64_t, uint64_t>, 4> Values;
};

void labelsOf(const SwitchCase *SC, CaseLabels &L, const ASTContext &Ctx) {
  for (const Stmt *S = SC; S;) {
    if (const auto *CS = dyn_cast<CaseStmt>(S)) {
      std::optional<uint64_t> Lo = constVal(CS->getLHS(), Ctx);
      std::optional<uint64_t> Hi =
          CS->getRHS() ? constVal(CS->getRHS(), Ctx) : Lo;
      if (Lo && Hi)
        L.Values.push_back({*Lo, *Hi});
      S = CS->getSubStmt();
    } else if (const auto *DS = dyn_cast<DefaultStmt>(S)) {
      L.HasDefault = true;
      S = DS->getSubStmt();
    } else {
      break;
    }
  }
}

void Analysis::report(const Stmt *At, const FunctionDecl *FD, StringRef Name,
                      const std::string &Msg) {
  SourceLocation SL = SM.getExpansionLoc(At->getBeginLoc());
  BR.EmitBasicReport(FD, Chk, Name, "QEMU guest-reachable abort", Msg,
                     PathDiagnosticLocation(SL, SM),
                     {At->getSourceRange()});
}

void Analysis::checkSinks(FnState &St) {
  if (St.ExcludedSink || !GuestReachable.count(St.FD))
    return;

  auto HasKnownAddrBound = [&]() -> bool {
    return St.Entry && St.Entry->Ops && St.Entry->Ops->RegionSize &&
           !St.Entry->Ops->SizeUnknown;
  };

  class V : public DynamicRecursiveASTVisitor {
  public:
    Analysis &A;
    FnState &St;
    bool KnownAddrBound;
    llvm::DenseSet<unsigned> SeenLines;
    V(Analysis &A, FnState &St, bool KAB)
        : A(A), St(St), KnownAddrBound(KAB) {}

    bool VisitBinaryOperator(BinaryOperator *BO) override {
      BinaryOperatorKind Op = BO->getOpcode();
      if (Op != BO_Div && Op != BO_Rem && Op != BO_DivAssign &&
          Op != BO_RemAssign)
        return true;
      const Expr *D = BO->getRHS();
      if (!D->getType()->isIntegerType() || constVal(D, A.Ctx))
        return true;
      if (!A.isMainFile(BO->getOperatorLoc()))
        return true;
      Taint T = A.taintOf(D, St);
      if (!T || T.Rank <= R_AccessSize)
        return true;
      if (T.Rank == R_Addr && !KnownAddrBound)
        return true;
      std::optional<Range> R = A.rangeOf(D, St, BO);
      if (R && R->Lo >= 1)
        return true;
      A.report(BO, St.FD, "Guest-controlled division by zero",
               std::string(Op == BO_Div || Op == BO_DivAssign ? "division"
                                                               : "modulo") +
                   " in '" + St.FD->getName().str() + "' by " + T.Label +
                   " can divide by zero" + rankSuffix(T.Rank, "sigfpe"));
      return true;
    }

    bool VisitCallExpr(CallExpr *CE) override {
      SinkKind K = sinkKind(CE);
      if (K == SinkKind::None)
        return true;
      if (!A.isMainFile(CE->getBeginLoc()))
        return true;
      unsigned Line = A.SM.getExpansionLineNumber(CE->getBeginLoc());
      if (!SeenLines.insert(Line).second)
        return true;
      handle(CE, K);
      return true;
    }

    void handle(const CallExpr *CE, SinkKind K) {
      const Stmt *Child = CE;
      for (const Stmt *P = St.PM->getParent(CE); P;
           Child = P, P = St.PM->getParent(P)) {
        if (const auto *CO = dyn_cast<ConditionalOperator>(P)) {
          if (Child == CO->getFalseExpr()) {
            assertForm(CE, CO->getCond(), K);
            return;
          }
          continue;
        }
        if (const auto *IS = dyn_cast<IfStmt>(P)) {
          if (Child == IS->getCond())
            continue;
          if (Child == IS->getElse() && emptyStmt(IS->getThen())) {
            assertForm(CE, IS->getCond(), K);
            return;
          }
          branchForm(CE, IS->getCond(), K, Child == IS->getElse());
          return;
        }
        if (const auto *SC = dyn_cast<SwitchCase>(P)) {
          switchForm(CE, SC, K);
          return;
        }
        if (const auto *CS = dyn_cast<CompoundStmt>(P)) {
          const Stmt *SP = St.PM->getParent(CS);
          if (const auto *SW = dyn_cast_or_null<SwitchStmt>(SP)) {
            const SwitchCase *Last = nullptr;
            for (const Stmt *S : CS->body()) {
              if (const auto *SC = dyn_cast<SwitchCase>(S))
                Last = SC;
              if (S == Child)
                break;
            }
            if (Last) {
              switchForm(CE, Last, K, SW);
              return;
            }
          }
          continue;
        }
        if (isa<WhileStmt, ForStmt, DoStmt>(P))
          continue;
      }
      if (St.Entry && K != SinkKind::Assert)
        A.report(CE, St.FD, "Guest-reachable abort",
                 std::string(sinkWord(K)) + " is reached unconditionally in '" +
                     St.FD->getName().str() + "', the " + St.Entry->Kind +
                     rankSuffix(R_Addr, "abort"));
    }

    void assertForm(const CallExpr *CE, const Expr *Cond, SinkKind K) {
      Taint T = A.taintOf(Cond, St);
      if (!T || T.Rank <= R_AccessSize)
        return;
      if (T.Rank == R_Addr && !KnownAddrBound)
        return;
      const Expr *U = unwrap(Cond);
      if (U->getType()->isPointerType())
        return;
      // Ignore pure non-equality checks on internal state (e.g. assert(x != NULL)).
      if (const auto *BO = dyn_cast<BinaryOperator>(U))
        if (BO->getLHS()->getType()->isPointerType() ||
            BO->getRHS()->getType()->isPointerType())
          return;
      if (A.provablyTrue(Cond, St, CE) || A.precededByInverseGuard(U, St, CE))
        return;
      A.report(CE, St.FD, "Guest-reachable assertion",
               std::string(sinkWord(K)) + " in '" + St.FD->getName().str() +
                   "' can fail on " + T.Label + rankSuffix(T.Rank, "abort"));
    }

    void branchForm(const CallExpr *CE, const Expr *Cond, SinkKind K,
                    bool InElse) {
      Taint T = A.taintOf(Cond, St);
      if (!T || T.Rank <= R_AccessSize)
        return;
      if (T.Rank == R_Addr && !KnownAddrBound)
        return;
      if (!InElse && A.provablyTrue(negate(Cond), St, CE))
        return;
      if (InElse && A.provablyTrue(Cond, St, CE))
        return;
      A.report(CE, St.FD, "Guest-reachable abort",
               std::string(sinkWord(K)) + " in '" + St.FD->getName().str() +
                   "' is reached on a branch selected by " + T.Label +
                   rankSuffix(T.Rank, "abort"));
    }

    void switchForm(const CallExpr *CE, const SwitchCase *SC, SinkKind K,
                    const SwitchStmt *SW = nullptr) {
      if (!SW)
        for (const Stmt *P = St.PM->getParent(SC); P; P = St.PM->getParent(P))
          if ((SW = dyn_cast<SwitchStmt>(P)))
            break;
      if (!SW)
        return;
      Taint T = A.taintOf(SW->getCond(), St);
      if (!T || T.Rank <= R_AccessSize)
        return;
      if (T.Rank == R_Addr && !KnownAddrBound)
        return;
      // Internal helpers called only within this TU that switch on an enum
      // already validated by their caller should not fire unless St.Entry is set.
      if (!St.Entry && !A.AddressTaken.count(St.FD) &&
          SW->getCond()->IgnoreParenImpCasts()->getType()->isEnumeralType())
        return;
      CaseLabels L;
      labelsOf(SC, L, A.Ctx);
      if (L.HasDefault && covers(SW, CE))
        return;
      std::string Where =
          L.HasDefault ? "the default case of a switch on "
                       : "a case of a switch on ";
      A.report(CE, St.FD, "Guest-reachable abort",
               std::string(sinkWord(K)) + " in '" + St.FD->getName().str() +
                   "' is reached in " + Where + T.Label +
                   rankSuffix(T.Rank, "abort"));
    }

    bool covers(const SwitchStmt *SW, const Stmt *At) {
      const Expr *C = SW->getCond();
      llvm::SmallVector<std::pair<uint64_t, uint64_t>, 16> Cases;
      for (const SwitchCase *SC = SW->getSwitchCaseList(); SC;
           SC = SC->getNextSwitchCase())
        if (const auto *CS = dyn_cast<CaseStmt>(SC)) {
          std::optional<uint64_t> Lo = constVal(CS->getLHS(), A.Ctx);
          std::optional<uint64_t> Hi =
              CS->getRHS() ? constVal(CS->getRHS(), A.Ctx) : Lo;
          if (Lo && Hi)
            Cases.push_back({*Lo, *Hi});
        }
      auto Covered = [&](uint64_t V) {
        for (auto &P : Cases)
          if (P.first <= V && V <= P.second)
            return true;
        return false;
      };
      uint64_t Step = 1;
      const Expr *Op = stripAllCasts(C);
      const VarDecl *VD = refVar(Op);
      if (St.Entry && St.Entry->Ops && VD &&
          VD == paramOrNull(St.Entry->AddrParam))
        Step = std::max<uint64_t>(1, St.Entry->Ops->accessSize().Lo);
      bool Pow2 = false;
      if (St.Entry && VD)
        for (const ParamSeed &P : St.Entry->Params)
          if (P.Rank == R_AccessSize && VD == paramOrNull(P.Index))
            Pow2 = true;
      std::optional<Range> R = A.rangeOf(C, St, At);
      if (!R || R->Hi - R->Lo > 65536)
        return false;
      for (uint64_t V = R->Lo; V <= R->Hi; V += Pow2 ? 0 : Step) {
        if (Pow2) {
          for (uint64_t P2 = 1; P2 <= R->Hi; P2 <<= 1)
            if (P2 >= R->Lo && !Covered(P2))
              return false;
          return true;
        }
        if (!Covered(V))
          return false;
        if (V + Step < V)
          break;
      }
      return true;
    }

    const ParmVarDecl *paramOrNull(unsigned I) {
      return I < St.FD->getNumParams() ? St.FD->getParamDecl(I) : nullptr;
    }

    const Expr *unwrap(const Expr *C) {
      C = stripAllCasts(C);
      if (const auto *CE = dyn_cast<CallExpr>(C))
        if (CE->getBuiltinCallee() == Builtin::BI__builtin_expect &&
            CE->getNumArgs() == 2)
          return unwrap(CE->getArg(0));
      if (const auto *UO = dyn_cast<UnaryOperator>(C))
        if (UO->getOpcode() == UO_LNot)
          if (const auto *UO2 =
                  dyn_cast<UnaryOperator>(stripAllCasts(UO->getSubExpr())))
            if (UO2->getOpcode() == UO_LNot)
              return unwrap(UO2->getSubExpr());
      if (const auto *SE = dyn_cast<StmtExpr>(C))
        for (const Stmt *S : SE->getSubStmt()->body())
          if (const auto *IS = dyn_cast<IfStmt>(S))
            return unwrap(IS->getCond());
      return C;
    }

    const Expr *negate(const Expr *C) {
      const auto *BO = dyn_cast<BinaryOperator>(unwrap(C));
      if (!BO || !BO->isComparisonOp())
        return nullptr;
      return BinaryOperator::Create(
          A.Ctx, const_cast<Expr *>(BO->getLHS()),
          const_cast<Expr *>(BO->getRHS()),
          BinaryOperator::negateComparisonOp(BO->getOpcode()), BO->getType(),
          BO->getValueKind(), BO->getObjectKind(), BO->getOperatorLoc(),
          FPOptionsOverride());
    }
  } Vis(*this, St, HasKnownAddrBound());
  Vis.TraverseStmt(St.FD->getBody());
}

void Analysis::checkFifoCalls(FnState &St) {
  if (St.ExcludedSink || !St.Entry)
    return;
  auto IsSink = [](StringRef N) {
    return N == "fifo8_pop" || N == "fifo8_push" || N == "fifo8_push_all" ||
           N == "fifo8_pop_bufptr" || N == "fifo8_peek" ||
           N == "fifo32_pop" || N == "fifo32_push" || N == "fifo32_push_all";
  };
  auto IsGuard = [](StringRef N) {
    return N.starts_with("fifo8_is_") || N.starts_with("fifo8_num_") ||
           N.starts_with("fifo32_is_") || N.starts_with("fifo32_num_") ||
           N == "fifo8_reset" || N == "fifo32_reset";
  };
  auto FifoField = [](const CallExpr *CE) -> const FieldDecl * {
    if (CE->getNumArgs() == 0)
      return nullptr;
    return targetOf(CE->getArg(0)).Field;
  };
  auto GuardedIn = [&](const FunctionDecl *F, const FieldDecl *FD) {
    bool Found = false;
    class G : public DynamicRecursiveASTVisitor {
    public:
      const FieldDecl *FD;
      bool &Found;
      std::function<bool(StringRef)> IsGuard;
      G(const FieldDecl *FD, bool &Found, std::function<bool(StringRef)> IG)
          : FD(FD), Found(Found), IsGuard(std::move(IG)) {}
      bool VisitCallExpr(CallExpr *CE) override {
        if (IsGuard(calleeName(CE)) && CE->getNumArgs() > 0 &&
            targetOf(CE->getArg(0)).Field == FD)
          Found = true;
        return !Found;
      }
      bool VisitMemberExpr(MemberExpr *ME) override {
        if (const auto *Inner =
                dyn_cast<MemberExpr>(stripAllCasts(ME->getBase())))
          if (Inner->getMemberDecl() == FD &&
              (ME->getMemberDecl()->getName() == "num" ||
               ME->getMemberDecl()->getName() == "capacity"))
            Found = true;
        return !Found;
      }
    } V(FD, Found, IsGuard);
    V.TraverseStmt(F->getBody());
    return Found;
  };

  class V : public DynamicRecursiveASTVisitor {
  public:
    llvm::SmallVector<const CallExpr *, 4> Calls;
    std::function<bool(StringRef)> IsSink;
    bool VisitCallExpr(CallExpr *CE) override {
      if (IsSink(calleeName(CE)))
        Calls.push_back(CE);
      return true;
    }
  } Vis;
  Vis.IsSink = IsSink;
  Vis.TraverseStmt(St.FD->getBody());

  for (const CallExpr *CE : Vis.Calls) {
    if (!isMainFile(CE->getBeginLoc()))
      continue;
    const FieldDecl *FD = FifoField(CE);
    if (!FD || GuardedIn(St.FD, FD))
      continue;
    report(CE, St.FD, "Guest-reachable FIFO assertion",
           calleeName(CE).str() + "() on '" + FD->getName().str() +
               "' in guest-reachable '" + St.FD->getName().str() +
               "' has no fill-level check; it asserts on a full or empty "
               "FIFO" + rankSuffix(R_Value, "abort"));
  }
}

void Analysis::run(const TranslationUnitDecl *TU) {
  collectFunctions(TU);
  computeReturnRanges();
  collectEntries(TU);
  for (unsigned Iter = 0; Iter < 8; ++Iter) {
    Changed = false;
    for (const FunctionDecl *FD : Fns)
      propagateFunction(*States[FD]);
    if (!Changed)
      break;
  }
  computeReachability();
  computeSiteRanges();
  for (const FunctionDecl *FD : Fns) {
    if (!isMainFile(FD->getLocation()))
      continue;
    checkSinks(*States[FD]);
    checkFifoCalls(*States[FD]);
  }
}

void QEMUGuestReachableAbortChecker::checkASTDecl(const TranslationUnitDecl *TU,
                                                  AnalysisManager &Mgr,
                                                  BugReporter &BR) const {
  Analysis A(Mgr.getASTContext(), BR, this);
  A.run(TU);
}

} // namespace

void ento::registerQEMUGuestReachableAbortChecker(CheckerManager &Mgr) {
  Mgr.registerChecker<QEMUGuestReachableAbortChecker>();
}

bool ento::shouldRegisterQEMUGuestReachableAbortChecker(
    const CheckerManager &Mgr) {
  return true;
}

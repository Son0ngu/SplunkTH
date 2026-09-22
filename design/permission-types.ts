// design/permission-types.ts
// Nguồn chuẩn tắc cho design/PERMISSIONS.md
// ⚠️ ĐÂY LÀ TỆP THIẾT KẾ — KHÔNG phải mã sản phẩm. Không import ở đâu.
// Mọi kiểu ở đây phải khớp PERMISSIONS.md.

// ═════════════════════════════════════════════════════════════
// RANH GIỚI TIN CẬY (trust boundary)
//
//   ToolRuntime ──► PermissionCoordinator ──► PermissionEngine
//                          │                        │
//                   CÓ I/O, CÓ THỂ NÉM        THUẦN TUÝ TUYỆT ĐỐI
//
//   Engine chỉ nhận PermissionEvaluationRequest ĐÃ CHUẨN BỊ.
//   Engine KHÔNG: realpath · đọc đĩa · gọi UI · ghi rule ·
//                 parse input tool · biết tên profile · biết tên tool cụ thể
// ═════════════════════════════════════════════════════════════

// ─────────────────────────────────────────────────────────────
// §4  QUYẾT ĐỊNH — union phân biệt
// ─────────────────────────────────────────────────────────────

/** Phán quyết của CHÍNH SÁCH. Do PermissionEngine sinh ra. */
export type PermissionDecision =
  | { kind: "allow"; reason: string; matchedRule?: PermissionRule }
  | { kind: "deny";  reason: string; matchedRule?: PermissionRule }
  | { kind: "ask";   reason: string; suggestedRule?: PermissionRule };

/** Hành vi của NGƯỜI DÙNG. Do ApprovalResolver sinh ra. KHÁC PermissionDecision. */
export type ApprovalResolution =
  | { kind: "allow-once" }
  | { kind: "allow-and-save"; rule: PermissionRule }
  | { kind: "deny" };

// ⛔ KHÔNG CÓ `updatedInput` — bất biến P9.
// ⛔ KHÔNG CÓ `persistableRule` trên decision — đề xuất rule nằm ở ApprovalResolver.

// ─────────────────────────────────────────────────────────────
// §5  TRUY CẬP TÀI NGUYÊN — mô hình chuẩn hoá
//
//  ⭐ SỰ TỒN TẠI CỦA ĐƯỜNG DẪN **KHÔNG** NGỤ Ý ĐỘT BIẾN.
//     `Read` cũng có đích. Đột biến được biểu diễn BẰNG `operation`,
//     không suy ra từ tên tool, không suy ra từ việc có `path`.
// ─────────────────────────────────────────────────────────────

export type FileOperation = "read" | "write" | "create" | "delete";

export interface FileResourceAccess {
  kind: "filesystem";
  operation: FileOperation;

  /** Đường dẫn tool yêu cầu — có thể tương đối. CHƯA chuẩn hoá. */
  requestedPath: string;

  /** Đã realpath. CHỈ có khi đích TỒN TẠI. */
  canonicalPath?: string;
  /** Đã realpath. Luôn có khi chuẩn hoá thành công — kể cả đích chưa tồn tại. */
  canonicalParentPath?: string;
}

export interface ProcessResourceAccess {
  kind: "process";
  operation: "execute";
}

export type ResourceAccess = FileResourceAccess | ProcessResourceAccess;

/** ⭐ `read`/`write`/`create`/`delete` — thao tác ĐỘT BIẾN. */
export declare function isMutating(access: ResourceAccess): boolean;

// ─────────────────────────────────────────────────────────────
// §5.3  SỰ THẬT QUYỀN — kết quả của trích xuất ĐÁNG TIN
// ─────────────────────────────────────────────────────────────

export interface PermissionFacts {
  /** ⭐ CHỈ để hiển thị/chẩn đoán. KHÔNG BAO GIỜ dùng cho logic an toàn. */
  toolName: string;
  /** ⭐ CHỈ là gợi ý. KHÔNG BAO GIỜ dùng cho logic an toàn (P11). */
  readOnly: boolean;

  /** ⭐ NGUỒN SỰ THẬT DUY NHẤT cho mọi logic an toàn. */
  resources: readonly ResourceAccess[];

  command?: CommandFacts;

  /** Từ TrustedPermissionHint.scope — khoá ghi nhớ quyết định. */
  scope?: string;
}

export interface CommandFacts {
  /** Nguyên văn đã chuẩn hoá tối thiểu. Dùng làm khoá khớp. */
  exactText: string;
  /** Token 0 — CHỈ để hiển thị. KHÔNG BAO GIỜ là biên an toàn (P11). */
  executable?: string;
  /** ⚠️ DEFERRED — không dùng cho uỷ quyền ở v0.1. */
  argv?: string[];
  /** ⚠️ KHÔNG chặn uỷ quyền ở MVP (OD-4). Giữ cho tổng quát hoá an toàn sau này. */
  shellSyntaxDetected: boolean;
}

// ─────────────────────────────────────────────────────────────
// §5.4  RANH GIỚI TRÍCH XUẤT ĐÁNG TIN
//
//  ⭐ Hard constraints thuộc HARNESS. Adapter do HARNESS đăng ký.
//     Tool ngoài KHÔNG BAO GIỜ tự khai báo sự thật quyền.
// ─────────────────────────────────────────────────────────────

export interface PermissionPreparationContext {
  workingDirectory: string;
  /** ⭐ Đã realpath MỘT LẦN lúc khởi tạo. */
  workspaceRootRealPath: string;
  sessionId: string;
  /** ⭐ Quyết định mặc định khi KHÔNG có adapter đáng tin. */
  toolOrigin: ToolOrigin;
  signal: AbortSignal;
}

export type ToolOrigin = "harness" | "external";

export interface TrustedToolPermissionAdapter {
  /**
   * ⭐ ĐƯỢC PHÉP dẫn xuất. ⛔ KHÔNG ĐƯỢC viết lại input (P9).
   */
  deriveFacts(
    validatedInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionFacts>;

  /**
   * ⭐ Gợi ý THUẦN. CHỈ được tin khi `toolOrigin === "harness"`.
   * ⛔ KHÔNG BAO GIỜ bỏ qua hard constraints (chúng đã chạy trước).
   */
  permissionHint?(
    validatedInput: JsonValue,
    facts: PermissionFacts,
  ): TrustedPermissionHint;
}

export interface TrustedPermissionHint {
  /** false ⇒ bỏ qua khớp rule. CHỈ có hiệu lực với tool do harness đăng ký. */
  requiresPermission: boolean;
  reason: string;
  scope?: string;
}

/** Tool đã đăng ký = descriptor + adapter quyền do HARNESS đăng ký. */
export interface RegisteredTool {
  descriptor: ToolDescriptor;
  permission: TrustedToolPermissionAdapter;
}

// ─────────────────────────────────────────────────────────────
// §6  RÀNG BUỘC CỨNG — chạy trên TÀI NGUYÊN, không trên tên tool
// ─────────────────────────────────────────────────────────────

export interface HardConstraint {
  readonly name: string;
  evaluate(
    facts: PermissionFacts,
    context: PermissionPreparationContext,
  ): HardConstraintResult;
}

export type HardConstraintResult =
  | { kind: "pass" }
  | { kind: "deny"; reason: string };

// ⛔ HardConstraint KHÔNG nhận ToolDescriptor — nếu nhận, nó sẽ có đường
//    để hard-code tên tool (vi phạm P8).

// ─────────────────────────────────────────────────────────────
// §7  RULE
// ─────────────────────────────────────────────────────────────

export interface PermissionRule {
  id: string;
  decision: "allow" | "ask" | "deny";
  match: RuleMatch;
  source: RuleSource;
  /** Cao hơn thắng — tầng 2 của selectWinner. */
  priority: number;
  reason: string;
}

/** ⭐ Thứ tự khai báo = thứ tự ưu tiên source trong selectWinner (§9.1). */
export type RuleSource = "CLI" | "SESSION" | "PERSISTED" | "PROFILE" | "BUILTIN";

export interface RuleMatch {
  /** ⭐ Khuyến nghị BỎ ở MVP — xem PERMISSIONS.md §8.5. */
  tool?: string | string[];
  /** Glob đường dẫn. ⛔ CHỈ khớp tool có FileResourceAccess. KHÔNG áp cho Bash. */
  pathPattern?: string;
  /** ⛔ v0.1: CHỈ dạng `exact` (OD-4). */
  command?: CommandMatcher;
  readOnlyOnly?: boolean;
  scope?: string;
}

export type CommandMatcher =
  /** ⭐ DUY NHẤT được hỗ trợ ở v0.1. Khớp `exactText` nguyên văn. */
  | { kind: "exact"; text: string }
  /** ⚠️ DEFERRED — không dùng ở v0.1. */
  | { kind: "argv-prefix"; executable: string; argv: string[] };

// ⛔ KHÔNG CÓ `inputPredicate` — bất biến P13.

// ─────────────────────────────────────────────────────────────
// §9  PROFILE
// ─────────────────────────────────────────────────────────────

export interface PermissionProfile {
  name: string;
  /** Rule dựng sẵn — source LUÔN là "PROFILE". */
  rules: PermissionRule[];
}

export interface ProfileCompiler {
  compile(
    profile: PermissionProfile,
    overrides: PermissionRule[],
  ): PermissionRule[];
}

export type ProfileName =
  | "ask" | "allow-edits" | "plan" | "deny-prompts" | "trusted";

// ─────────────────────────────────────────────────────────────
// §11  ENGINE — THUẦN TUÝ
// ─────────────────────────────────────────────────────────────

/** ⭐ Đầu vào DUY NHẤT của engine. Mọi I/O đã xảy ra TRƯỚC đó. */
export interface PermissionEvaluationRequest {
  facts: PermissionFacts;
  rules: readonly PermissionRule[];
  /** ⭐ CHỈ có khi tool do harness đăng ký (`toolOrigin === "harness"`). */
  hint?: TrustedPermissionHint;
}

export interface PermissionEngine {
  /** ⭐ HÀM THUẦN. Không I/O, không ném, không tương tác. */
  evaluate(request: PermissionEvaluationRequest): PermissionDecision;
}

// ⛔ Engine KHÔNG có: mode() · setMode() · addRule() · removeRule() · rules()
// ⛔ Engine KHÔNG nhận: PermissionContext · ToolDescriptor · filesystem service

// ─────────────────────────────────────────────────────────────
// §12  ĐIỀU PHỐI
// ─────────────────────────────────────────────────────────────

export interface PermissionCoordinator {
  prepare(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PreparedEvaluation>;

  evaluate(
    tool: RegisteredTool,
    rawInput: JsonValue,
    context: PermissionPreparationContext,
  ): Promise<PermissionOutcome>;
}

/** Kết quả bước chuẩn bị — ĐÓNG BĂNG, dùng cho cả đánh giá LẪN thực thi. */
export interface PreparedEvaluation {
  /** ⭐ ĐỐI TƯỢNG CHÍNH XÁC mà `execute()` sẽ nhận (P9). */
  validatedInput: JsonValue;
  facts: PermissionFacts;
  hint?: TrustedPermissionHint;
  /** Có khi bước chuẩn bị thất bại ⇒ deny, không chạy engine. */
  preparationError?: { reason: string };
}

export type PermissionOutcome =
  | { kind: "allow"; decision: PermissionDecision; prepared: PreparedEvaluation }
  | { kind: "deny";  decision: PermissionDecision; prepared: PreparedEvaluation }
  | { kind: "ask";   decision: PermissionDecision; prepared: PreparedEvaluation };

// ─────────────────────────────────────────────────────────────
// §13  BỘ GIẢI QUYẾT PHÊ DUYỆT
// ─────────────────────────────────────────────────────────────

export interface ApprovalResolver {
  resolve(
    ask: Extract<PermissionDecision, { kind: "ask" }>,
    request: PermissionRequest,
    context: PermissionPreparationContext,
  ): Promise<ApprovalResolution>;
}

export interface PermissionRequest {
  facts: PermissionFacts;
  /** Rule thắng, nếu có — cơ sở để tự dựng `suggestedRule`. */
  winner: PermissionRule | null;
}

// ⭐ `suggestedRule` do ApprovalResolver tạo, KHÔNG do engine.

// ─────────────────────────────────────────────────────────────
// §16  LƯU TRỮ
// ─────────────────────────────────────────────────────────────

export interface RuleStore {
  /** ⭐ Chỉ `ApprovalResolution.allow-and-save` gọi được hàm này. */
  add(rule: PermissionRule): void;
  remove(id: string): void;
  all(): readonly PermissionRule[];
}

// ─────────────────────────────────────────────────────────────
// TOOLS.md — seam tích hợp (chỉ thêm phần quyền, không đổi 7 phương thức)
// ─────────────────────────────────────────────────────────────

export interface ToolDescriptor {
  // … 7 phương thức của design/TOOLS.md giữ nguyên …
  // ⛔ KHÔNG có describeTargetPath / describeCommand / mutationKind.
  //    Suy luận an toàn KHÔNG nằm trong trường descriptor tuỳ ý.
}

export interface ToolContext {
  // … như TOOLS.md …
  registeredTools: ReadonlyMap<string, RegisteredTool>;
}

// ─────────────────────────────────────────────────────────────
// TIỆN ÍCH THUẦN — kiểm thử độc lập được (P7)
// ─────────────────────────────────────────────────────────────

/** ⭐ Hàm THUẦN, tất định. Duyệt ĐỦ 5 tầng, không thoát sớm (§9). */
export declare function selectWinner(
  matched: readonly PermissionRule[],
): PermissionRule | null;

export declare function allMatchingRules(
  rules: readonly PermissionRule[],
  facts: PermissionFacts,
): PermissionRule[];

export declare function specificity(match: RuleMatch): number;

/** ⭐ So TỪNG THÀNH PHẦN đường dẫn. KHÔNG bao giờ so tiền tố chuỗi (§14.3). */
export declare function isInside(childReal: string, rootReal: string): boolean;

/** ⭐ Đi lên tổ tiên gần nhất TỒN TẠI, không chỉ `dirname` (§14.2). */
export declare function canonicalizeFileAccess(
  requestedPath: string,
  operation: FileOperation,
  workspaceRootRealPath: string,
): FileResourceAccess;

export declare function normalizeCommandText(commandText: string): string;

export declare function detectShellSyntax(commandText: string): boolean;

export type JsonValue =
  | null | boolean | number | string
  | JsonValue[] | { [k: string]: JsonValue };

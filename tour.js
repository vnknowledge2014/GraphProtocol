/* Client-side deterministic ShopOps evaluator for Tour of GAP (8 interactive steps) */
(function () {
  "use strict";

  const STORAGE_KEY = "gap-tour-progress";

  const FIXTURES = {
    customers: {
      1: { id: 1, name: "Alice Nguyen", tier: "VIP", email: "alice@shopops.local" },
      2: { id: 2, name: "Bob Tran", tier: "STANDARD", email: "bob@shopops.local" },
      3: { id: 3, name: "Clara Do", tier: "VIP", email: "clara@shopops.local" },
    },
    orders: {
      1: [{ id: 501, total: 129.0, status: "SHIPPED" }],
      2: [{ id: 502, total: 48.5, status: "PAID" }],
      3: [{ id: 503, total: 310.0, status: "DELIVERED" }],
    },
    notes: {
      1: { vipPriority: true, lastTicket: "fast-ship" },
      2: { vipPriority: false, lastTicket: "invoice-copy" },
      3: { vipPriority: true, lastTicket: "gift-wrap" },
    },
  };

  function getStepsSpec(lang) {
    const isVi = lang === "vi";
    return [
      {
        title: isVi ? "1. Xin chào Siêu đồ thị (Truy vấn Định kiểu 1:1)" : "1. Hello Supergraph (1:1 Typed Query)",
        goal: isVi
          ? "Chỉ chọn đúng các trường khách hàng cần dùng — GAP trả JSON khớp chính xác cấu trúc truy vấn 1:1."
          : "Select only the exact customer fields your agent needs — GAP returns JSON matching your query shape 1:1.",
        task: isVi
          ? "Thêm `tier` vào bên trong `shop_customer(id: 1) { ... }`, nhấn Chạy Thử rồi bấm Kiểm tra."
          : "Add `tier` inside `shop_customer(id: 1) { ... }` and press Run, then click Check Step.",
        hint: isVi
          ? "Sửa khối `shop_customer(id: 1)` thành `{ id name tier }` để nhận thêm hạng thành viên của Alice."
          : "Edit line 2 to `shop_customer(id: 1) { id name tier }` so the response includes Alice's customer tier.",
        code: "query {\n  shop_customer(id: 1) {\n    id\n    name\n  }\n}",
        vars: "{}",
        check: (src) => /\btier\b/.test(src) && /shop_customer/.test(src),
        failMsg: isVi
          ? "Chưa thấy trường `tier` trong truy vấn `shop_customer`."
          : "Add `tier` to the `shop_customer` selection set first.",
        passMsg: isVi
          ? "Chuẩn! Phản hồi JSON phản chiếu đúng 3 trường `id`, `name`, `tier` theo tỷ lệ 1:1."
          : "Passed! JSON output mirrors your exact `{ id name tier }` selection 1:1.",
      },
      {
        title: isVi ? "2. Truy vấn Liên nhánh (REST `shop` + MCP `notes`)" : "2. Cross-Branch Query (`shop` REST + `notes` MCP)",
        goal: isVi
          ? "Gọi gộp một đối tượng OpenAPI với một trường lá scalar `JSON` từ MCP chỉ trong một request duy nhất."
          : "Combine an OpenAPI Object type with an MCP `JSON` scalar leaf in one gateway call.",
        task: isVi
          ? "Thêm `customer_notes(customer_id: 1)` vào trong `query { ... }` (lưu ý KHÔNG mở ngoặc nhọn `{ ... }` vì đó là kiểu scalar JSON!)."
          : "Add `customer_notes(customer_id: 1)` on its own line inside `query { ... }` (without `{ ... }` braces — it is a JSON scalar!).",
        hint: isVi
          ? "Viết dòng `customer_notes(customer_id: 1)` không có dấu ngoặc nhọn ngay bên dưới `shop_customer(...)`."
          : "Keep `customer_notes(customer_id: 1)` brace-free right below `shop_customer(id: 1) { id name tier }`.",
        code: "query {\n  shop_customer(id: 1) {\n    id\n    name\n    tier\n  }\n}",
        vars: "{}",
        check: (src) => /customer_notes\s*\([^)]*\)/.test(src) && !/customer_notes\s*\([^)]*\)\s*\{/.test(src),
        failMsg: isVi
          ? "Hãy thêm `customer_notes(customer_id: 1)` không kèm `{ ... }`."
          : "Include `customer_notes(customer_id: 1)` without curly braces `{ ... }`.",
        passMsg: isVi
          ? "Tuyệt vời! Cả nhánh REST lẫn nhánh MCP cùng chạy trong 1 truy vấn duy nhất."
          : "Passed! Both REST (`shop`) and MCP (`notes`) branches resolved in 1 gateway request.",
      },
      {
        title: isVi ? "3. Tham số Hóa Bằng Variables & PlanCache (`INV-09`)" : "3. Parameterized Variables & Hot PlanCache (`INV-09`)",
        goal: isVi
          ? "Tách dữ liệu nhập khỏi cú pháp bằng `$cid: Int!` để GAP tái sử dụng kế hoạch thực thi đã biên dịch sẵn."
          : "Separate user input from query syntax using `$cid: Int!` so GAP hits the compiled `PlanCache` across requests.",
        task: isVi
          ? 'Đổi hộp Variables JSON từ `{ "cid": 1 }` thành `{ "cid": 2 }` rồi nhấn Chạy Thử & Kiểm tra.'
          : 'Change the Variables JSON from `{ "cid": 1 }` to `{ "cid": 2 }` and click Run & Check Step.',
        hint: isVi
          ? 'Thay `{"cid": 2}` trong ô Variables phía dưới để lấy hồ sơ của Bob mà không sửa câu query.'
          : 'In the Variables JSON box below the editor, set `{"cid": 2}` so Bob\'s record returns without altering the query string.',
        code: "query GetCustomer($cid: Int!) {\n  shop_customer(id: $cid) {\n    id\n    name\n    tier\n  }\n  customer_notes(customer_id: $cid)\n}",
        vars: '{\n  "cid": 1\n}',
        check: (src, vars) => /\$cid\b/.test(src) && vars && Number(vars.cid) === 2,
        failMsg: isVi
          ? 'Hãy đặt `"cid": 2` hợp lệ trong ô Variables JSON.'
          : 'Set `"cid": 2` inside the Variables JSON box.',
        passMsg: isVi
          ? "Chuẩn xác! Chuỗi query giữ nguyên 100% nên PlanCache trúng cache nóng ngay tức thì."
          : "Passed! Query text stayed invariant so PlanCache reused the compiled plan for cid=2.",
      },
      {
        title: isVi ? "4. Dập tắt Vòng lặp N+1 Bằng `@join` (`INV-18`)" : "4. Eliminate Agent N+1 Loops (`@join` + `INV-18`)",
        goal: isVi
          ? "Lấy danh sách khách hàng kèm `orders { id total }` lồng nhau mà chỉ tốn 1 yêu cầu gom lô xuống backend."
          : "Fetch multiple customers together with their nested `orders { id total }` in one gateway turn and bounded batched backend calls.",
        task: isVi
          ? "Thêm khối lồng `orders { id total }` vào bên trong `shop_customers(limit: 3)` rồi nhấn Chạy Thử."
          : "Include nested `orders { id total }` inside `shop_customers(limit: 3)` and click Run to watch 1 batched backend call replace 3 sequential loops.",
        hint: isVi
          ? "Viết `orders { id total }` bên trong `shop_customers(limit: 3) { ... }`."
          : "Inside `shop_customers(limit: 3) { ... }`, add `orders { id total }`.",
        code: "query ShopOpsCustomers {\n  shop_customers(limit: 3) {\n    id\n    name\n  }\n}",
        vars: "{}",
        check: (src) => /shop_customers/.test(src) && /orders\s*\{[^}]*\btotal\b/.test(src),
        failMsg: isVi
          ? "Hãy thêm `orders { id total }` vào trong `shop_customers`."
          : "Add nested `orders { id total }` inside `shop_customers`.",
        passMsg: isVi
          ? "Đạt chuẩn INV-18! DataLoader gom cả 3 khách hàng vào đúng 1 lệnh GET /orders?ids=1,2,3."
          : "Passed INV-18! DataLoader coalesced all 3 customer IDs into 1 GET /orders?ids=1,2,3 batch.",
      },
      {
        title: isVi ? "5. Khám phá Lũy tiến MCP (`L0 -> L1 -> L2`)" : "5. Progressive MCP Discovery (`L0 -> L1 -> L2`)",
        goal: isVi
          ? "Tìm kiếm hàng trăm công cụ bằng `gap_search` thay vì đổ 203.421 JSON tokens làm phình prompt."
          : "Explore hundreds of enterprise tools using `gap_search` instead of bloating prompts with 203,421 JSON tokens.",
        task: isVi
          ? 'Đổi `"name": "gap_describe"` thành `"name": "gap_search"` kèm `"query": "refund"` trong `arguments` rồi nhấn Chạy Thử.'
          : 'Change `"name": "gap_describe"` to `"name": "gap_search"` with `"query": "refund"` inside arguments and click Run.',
        hint: isVi
          ? 'Sửa thành `"name": "gap_search"` và `"arguments": { "query": "refund", "limit": 3 }`.'
          : 'Set `"name": "gap_search"` and `"arguments": { "query": "refund", "limit": 3 }`.',
        code: '{\n  "jsonrpc": "2.0",\n  "id": 5,\n  "method": "tools/call",\n  "params": {\n    "name": "gap_describe",\n    "arguments": { "overview": true }\n  }\n}',
        vars: "{}",
        check: (src) => /"name"\s*:\s*"gap_search"/.test(src) && /"query"\s*:\s*"refund"/i.test(src),
        failMsg: isVi
          ? 'Cần gọi `"name": "gap_search"` kèm `"query": "refund"`.'
          : 'Invoke `"name": "gap_search"` with `"query": "refund"` inside `arguments`.',
        passMsg: isVi
          ? "Đạt! Tìm kiếm L1 đã lọc quyền Cedar trước khi trả các thao tác hoàn tiền phù hợp."
          : "Passed! L1 `gap_search` applied Cedar pre-filtering and located refund ops in ~180 tokens.",
      },
      {
        title: isVi ? "6. Kiểm duyệt Thao tác (`dry_run` & Luật Cedar 2 Người)" : "6. Guarded Mutations (`dry_run` & Two-Person Cedar)",
        goal: isVi
          ? "Chạy nháp thao tác `IRREVERSIBLE` bằng `dry_run: true`, và xem vì sao chạy thật thiếu người duyệt thứ 2 sẽ bị chặn `403`."
          : "Preview `IRREVERSIBLE` mutations safely with `dry_run: true`, then observe deterministic Cedar two-person denial when unapproved.",
        task: isVi
          ? 'Đặt `"dry_run": true` trong hộp Variables JSON rồi nhấn Chạy Thử & Kiểm tra.'
          : 'Set `"dry_run": true` in Variables JSON and Run, then verify why live refunds require `approverIsDifferent: true`.',
        hint: isVi
          ? 'Đặt `"dry_run": true` ở hộp Variables để mô phỏng an toàn trước khi hoàn tiền thật.'
          : 'Ensure Variables JSON has `{"dry_run": true, "approverIsDifferent": false}`.',
        code: "mutation IssueRefund {\n  shop_issue_refund(order_id: 101, amountCents: 4500) {\n    ok\n    refundId\n    sideEffect\n  }\n}",
        vars: '{\n  "dry_run": false,\n  "approverIsDifferent": false\n}',
        check: (src, vars) => /shop_issue_refund/.test(src) && vars && (vars.dry_run === true || vars.approverIsDifferent === true),
        failMsg: isVi
          ? 'Thao tác thật chưa có người duyệt thứ 2 bị chặn 403! Hãy bật `"dry_run": true` trong Variables JSON.'
          : 'Unapproved live refunds fail closed (403)! Enable `"dry_run": true` or `"approverIsDifferent": true` in Variables JSON.',
        passMsg: isVi
          ? "Chính xác! Chế độ `dry_run` kiểm chứng được chính sách an toàn mà không chạm trạng thái thanh toán."
          : "Passed! Guarded mutation validated deterministically with full Cedar enforcement.",
      },
      {
        title: isVi ? "7. Phân loại 0-Output-Token (`Query.gap.decide`)" : "7. Zero-Output-Token Decision (`Query.gap.decide`)",
        goal: isVi
          ? "Thực hiện phân loại nhanh `CHOICE` qua `Query.gap.decide` với `outputTokens == 0` (`GQL-025`, `RTE-050`)."
          : "Route rapid classification checks via `Query.gap.decide` in `CHOICE` mode with `outputTokens == 0` (`GQL-025`, `RTE-050`).",
        task: isVi
          ? 'Thêm lựa chọn `"refund"` vào danh sách `options` (vd: `["refund", "shipping", "billing"]`) và nhấn Chạy Thử.'
          : 'Pass `"refund"` inside the `options` list (e.g. `["refund", "shipping", "billing"]`) and click Run.',
        hint: isVi
          ? 'Sửa tham số `options` thành `["refund", "shipping", "billing"]`.'
          : 'Set `options: ["refund", "shipping", "billing"]` in `Query.gap.decide(...)`.',
        code: 'query {\n  gap {\n    decide(task: "Customer requests damaged item payback", options: ["shipping", "billing"]) {\n      choice\n      confidence\n      degraded\n      outputTokens\n    }\n  }\n}',
        vars: "{}",
        check: (src) => /decide\s*\(/.test(src) && /"refund"/i.test(src),
        failMsg: isVi
          ? 'Hãy thêm `"refund"` vào mảng `options` của `decide(...)`.'
          : 'Add `"refund"` to the `options` array inside `decide(...)`.',
        passMsg: isVi
          ? 'Hoàn hảo! `Query.gap.decide` chọn `"refund"` với 0 token sinh thêm từ LLM.'
          : 'Passed! `Query.gap.decide` routed cleanly to `"refund"` with `outputTokens: 0`.',
      },
      {
        title: isVi ? "8. Nhúng Trong Tiến trình & Đổi Nhánh Nóng (`v1.2.6`)" : "8. In-Process Rust Embed & Atomic Branch Swap (`v1.2.6`)",
        goal: isVi
          ? "Dùng `EmbeddedGatewayBuilder` với feature `embed-minimal`, đăng ký nhánh nóng không khóa qua `ArcSwap` mà vẫn giữ `.fallback()` SPA."
          : "Use `EmbeddedGatewayBuilder` with `embed-minimal`, register a new branch without locking queries (`ArcSwap`), and call `gw.execute()` directly in memory.",
        task: isVi
          ? "Bổ sung lời gọi `register_branch(` cùng `into_routes_explicit()` vào đoạn mã và bấm Kiểm tra."
          : "Include `register_branch(` in your snippet alongside `into_routes_explicit()` and click Run & Check Step.",
        hint: isVi
          ? 'Gọi `gw.register_branch("loyalty", loyalty_conn, TrustTier::T1).await?;` trước `into_routes_explicit()`.'
          : 'Ensure the snippet calls `gw.register_branch("loyalty", ...)` before `gw.into_routes_explicit()`.',
        code: 'let gw = EmbeddedGatewayBuilder::from_config(cfg)\n    .with_branch("shop", TrustTier::T1, shop_conn)?\n    .with_a2a_text_agent(shopops_helper)\n    .build().await?;\n// Add live branch swap below before building router:\nlet app = Router::new().merge(gw.into_routes_explicit()).fallback(host_spa);',
        vars: "{}",
        check: (src) => /register_branch\s*\(/.test(src) && /into_routes_explicit/.test(src),
        failMsg: isVi
          ? "Chưa thấy lời gọi `register_branch(` trong đoạn mã Rust."
          : "Add `gw.register_branch(...)` before `into_routes_explicit()`.",
        passMsg: isVi
          ? "Hoàn thành xuất sắc toàn bộ 8 bước Tour of GAP! Hãy tiếp tục tới Học viện GAP (16 bài CLI)."
          : "Congratulations! All 8 Tour steps passed. Continue to GAP Academy for the 16-lesson Rust CLI track.",
      },
    ];
  }

  function extractFields(block) {
    const known = ["id", "name", "tier", "email"];
    return known.filter((f) => new RegExp("\\b" + f + "\\b").test(block));
  }

  function projectRow(row, fields) {
    if (!fields.length) return { id: row.id };
    const out = {};
    for (const f of fields) out[f] = row[f];
    return out;
  }

  function evaluateStep(stepIdx, code, rawVars, lang) {
    const isVi = lang === "vi";
    let vars = {};
    try {
      vars = rawVars.trim() ? JSON.parse(rawVars) : {};
    } catch (err) {
      return {
        json: {
          errors: [
            {
              message: (isVi ? "Lỗi cú pháp JSON trong ô Variables: " : "Variables JSON syntax error: ") + err.message,
              extensions: { code: "BAD_USER_INPUT" },
            },
          ],
        },
        trace: { abortedAt: "VariableParser", error: err.message },
        vars: null,
      };
    }

    if (stepIdx <= 2) {
      if (/customer_notes\s*\([^)]*\)\s*\{/.test(code)) {
        return {
          json: {
            errors: [
              {
                message: isVi
                  ? "GAP_VALIDATION_ERROR: Trường `customer_notes` trả kiểu scalar JSON, không được mở ngoặc `{ ... }`."
                  : "GAP_VALIDATION_ERROR: Field `customer_notes` returns a JSON scalar leaf and cannot have sub-selections `{ ... }`.",
                extensions: { code: "GQL_SCALAR_SELECTION" },
              },
            ],
          },
          trace: { stage: "apollo-compiler validator", status: "REJECTED (400)" },
          vars,
        };
      }
      const cid = Number(vars.cid || (code.match(/id\s*:\s*(\d+)/) || [])[1] || 1);
      const row = FIXTURES.customers[cid] || FIXTURES.customers[1];
      const custMatch = code.match(/shop_customer\s*\([^)]*\)\s*\{([\s\S]*?)\}/);
      const fields = custMatch ? extractFields(custMatch[1]) : ["id", "name"];
      const data = { shop_customer: projectRow(row, fields) };
      const branches = ["shop (OpenAPI)"];
      const calls = [{ branch: "shop", protocol: "REST", call: `GET /customers/${row.id}` }];
      if (/customer_notes\s*\([^)]*\)/.test(code)) {
        data.customer_notes = FIXTURES.notes[row.id] || FIXTURES.notes[1];
        branches.push("notes (MCP)");
        calls.push({ branch: "notes", protocol: "MCP", call: `customer_notes(customer_id=${row.id})` });
      }
      return {
        json: { data },
        trace: {
          snapshotGeneration: 1,
          arcSwapPinNs: 15,
          cedarDecision: "PERMIT (Read, <0.1ms)",
          planCacheHit: stepIdx === 2 && /\$cid\b/.test(code),
          branchesTouched: branches,
          connectorCalls: calls,
          mlInvokedOnHotPath: 0,
        },
        vars,
      };
    }

    if (stepIdx === 3) {
      const hasOrders = /orders\s*\{[^}]*\}/.test(code);
      const custBlock = code.match(/shop_customers\s*\([^)]*\)\s*\{([\s\S]*)/);
      const fields = custBlock ? extractFields(custBlock[1].replace(/orders\s*\{[\s\S]*?\}/, "")) : ["id", "name"];
      const rows = [1, 2, 3].map((id) => {
        const item = projectRow(FIXTURES.customers[id], fields);
        if (hasOrders) item.orders = FIXTURES.orders[id];
        return item;
      });
      return {
        json: { data: { shop_customers: rows } },
        trace: {
          batchJoinActive: hasOrders,
          inv18Rule: "ceil(3 unique_keys / 50 max_batch) = 1 call",
          upstreamRequests: hasOrders
            ? ["GET /customers?limit=3", "GET /orders?ids=1,2,3 (1 DataLoader batch)"]
            : ["GET /customers?limit=3"],
          mlInvokedOnHotPath: 0,
        },
        vars,
      };
    }

    if (stepIdx === 4) {
      const isSearch = /"name"\s*:\s*"gap_search"/.test(code);
      if (isSearch) {
        return {
          json: {
            toolsCatalogTokens: 651,
            method: "L1 gap_search",
            matches: [
              { operation: "Mutation.shop_issue_refund", branch: "shop", score: 0.96 },
              { operation: "Query.shop_orders", branch: "shop", score: 0.84 },
            ],
            filteredAdminToolsHidden: 4,
          },
          trace: {
            mcpSurface: "5 static tools (651 tokens vs 203,421)",
            inv05CedarPreFilter: "applied BEFORE ranking",
            tokensUsed: 184,
          },
          vars,
        };
      }
      return {
        json: {
          toolsCatalogTokens: 651,
          overview: {
            branches: [
              { id: "shop", protocol: "REST", ops: 4 },
              { id: "notes", protocol: "MCP", ops: 1 },
            ],
          },
        },
        trace: { mcpSurface: "5 static tools (651 tokens fixed)", discoveryLevel: "L0 overview" },
        vars,
      };
    }

    if (stepIdx === 5) {
      const dryRun = vars.dry_run === true;
      const twoPerson = vars.approverIsDifferent === true;
      if (dryRun) {
        return {
          json: {
            data: {
              shop_issue_refund: {
                ok: true,
                refundId: "dry-run-preview-101",
                sideEffect: "IRREVERSIBLE (dry_run simulated)",
              },
            },
          },
          trace: {
            cedarEvalMs: 0.05,
            decision: "PERMIT (dry_run preview)",
            stateChanged: false,
            mlInvolved: false,
          },
          vars,
        };
      }
      if (twoPerson) {
        return {
          json: {
            data: {
              shop_issue_refund: {
                ok: true,
                refundId: "ref-2026-101",
                sideEffect: "IRREVERSIBLE",
              },
            },
          },
          trace: {
            cedarEvalMs: 0.06,
            decision: "PERMIT (two-person approval verified)",
            blake3Receipt: "eddsa+mldsa65 signed",
            mlInvolved: false,
          },
          vars,
        };
      }
      return {
        json: {
          errors: [
            {
              message: isVi
                ? "403 GAP_FORBIDDEN: Thao tác IRREVERSIBLE cần dry_run: true hoặc approverIsDifferent: true"
                : "403 GAP_FORBIDDEN: IRREVERSIBLE mutation requires dry_run: true or distinct approver",
              extensions: { code: "CEDAR_FORBID", policy: "forbid-mutate-irreversible-or-unknown-unapproved" },
            },
          ],
        },
        trace: { cedarEvalMs: 0.06, decision: "DENY (forbid > permit)", mlInvolved: false },
        vars,
      };
    }

    if (stepIdx === 6) {
      const hasRefund = /"refund"/i.test(code);
      return {
        json: {
          data: {
            gap: {
              decide: {
                choice: hasRefund ? "refund" : "billing",
                confidence: hasRefund ? 0.94 : 0.71,
                degraded: false,
                outputTokens: 0,
              },
            },
          },
        },
        trace: {
          primitive: "Query.gap.decide (GQL-025 / RTE-050)",
          mode: "CHOICE",
          generativeOutputTokens: 0,
        },
        vars,
      };
    }

    // Step 7: Embedded Mesh v2
    const swapped = /register_branch\s*\(/.test(code);
    return {
      json: {
        embedded: true,
        feature: "embed-minimal",
        activeBranches: swapped ? ["shop", "loyalty"] : ["shop"],
        hostSpaFallback: /into_routes_explicit/.test(code) ? "preserved" : "check router",
      },
      trace: {
        transport: "InProcess (0 subprocess spawns)",
        arcSwapGeneration: swapped ? 2 : 1,
        lockFreeSwap: swapped,
        a2aHook: /with_a2a_text_agent/.test(code) ? "with_a2a_text_agent active" : "disabled",
      },
      vars,
    };
  }

  function loadProgress() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch (_e) {
      return [];
    }
  }

  function setInlineCode(el, text) {
    if (!el) return;
    el.textContent = "";
    const parts = String(text || "").split(/`([^`]+)`/);
    for (let i = 0; i < parts.length; i += 1) {
      if (i % 2 === 1) {
        const code = document.createElement("code");
        code.textContent = parts[i];
        el.appendChild(code);
      } else if (parts[i]) {
        el.appendChild(document.createTextNode(parts[i]));
      }
    }
  }

  function saveProgress(doneList) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(doneList));
    } catch (_e) {}
  }

  document.addEventListener("DOMContentLoaded", () => {
    const ws = document.getElementById("tour-workspace");
    if (!ws) return;

    const lang = ws.getAttribute("data-lang") === "vi" ? "vi" : "en";
    const steps = getStepsSpec(lang);
    let current = 0;
    const completed = new Set(loadProgress());

    const stepBtns = ws.querySelectorAll("[data-tour-step]");
    const stepPill = document.getElementById("tour-step-pill");
    const stepTitle = document.getElementById("tour-step-title");
    const stepGoal = document.getElementById("tour-step-goal");
    const stepTask = document.getElementById("tour-step-task");
    const hintBox = document.getElementById("tour-hint-box");
    const hintText = document.getElementById("tour-hint-text");
    const editor = document.getElementById("tour-editor");
    const varsEditor = document.getElementById("tour-vars-editor");
    const runBtn = document.getElementById("tour-run-btn");
    const checkBtn = document.getElementById("tour-check-btn");
    const hintBtn = document.getElementById("tour-hint-btn");
    const resetBtn = document.getElementById("tour-reset-btn");
    const prevBtn = document.getElementById("tour-prev-step");
    const nextBtn = document.getElementById("tour-next-step");
    const outJson = document.getElementById("tour-output-json");
    const outTrace = document.getElementById("tour-output-trace");
    const checkResult = document.getElementById("tour-check-result");
    const progCount = document.getElementById("tour-progress-count");
    const progFill = document.getElementById("tour-progress-fill");
    const tabBtns = Array.from(ws.querySelectorAll("[data-tour-tab]"));

    function switchTab(name) {
      for (const btn of tabBtns) {
        const t = btn.getAttribute("data-tour-tab");
        const active = t === name;
        btn.setAttribute("aria-selected", String(active));
        btn.tabIndex = active ? 0 : -1;
        const panel = document.getElementById(`tour-panel-${t}`);
        if (panel) panel.hidden = !active;
      }
    }

    function updateProgressUI() {
      if (progCount) progCount.textContent = `${completed.size} / ${steps.length}`;
      if (progFill) progFill.style.inlineSize = `${Math.round((completed.size / steps.length) * 100)}%`;
      stepBtns.forEach((btn, idx) => {
        const b = btn.querySelector(`[data-step-badge="${idx}"]`);
        if (b) {
          b.textContent = completed.has(idx) ? "OK" : "";
          b.classList.toggle("is-done", completed.has(idx));
        }
      });
    }

    function loadStep(idx, resetCode) {
      current = Math.max(0, Math.min(steps.length - 1, idx));
      const st = steps[current];
      stepBtns.forEach((btn, i) => {
        const act = i === current;
        btn.classList.toggle("is-active", act);
        btn.setAttribute("aria-current", act ? "step" : "false");
      });
      if (stepPill) stepPill.textContent = `${lang === "vi" ? "Bước" : "Step"} ${current + 1} / ${steps.length}`;
      if (stepTitle) setInlineCode(stepTitle, st.title);
      if (stepGoal) setInlineCode(stepGoal, st.goal);
      if (stepTask) setInlineCode(stepTask, st.task);
      if (hintText) setInlineCode(hintText, st.hint);
      if (hintBox) hintBox.hidden = true;
      if (prevBtn) prevBtn.disabled = current === 0;
      if (nextBtn) nextBtn.disabled = current === steps.length - 1;
      if (resetCode !== false) {
        if (editor) editor.value = st.code;
        if (varsEditor) varsEditor.value = st.vars;
      }
      runQuery(false);
    }

    function runQuery(focusJson) {
      const code = editor ? editor.value : "";
      const rawVars = varsEditor ? varsEditor.value : "{}";
      const res = evaluateStep(current, code, rawVars, lang);
      if (outJson) outJson.textContent = JSON.stringify(res.json, null, 2);
      if (outTrace) outTrace.textContent = JSON.stringify(res.trace, null, 2);
      if (focusJson) switchTab("json");
      return res;
    }

    function checkCurrentStep() {
      const res = runQuery(false);
      const st = steps[current];
      const code = editor ? editor.value : "";
      const ok = res.vars !== null && st.check(code, res.vars);
      if (checkResult) {
        setInlineCode(checkResult, ok ? st.passMsg : st.failMsg);
        checkResult.classList.toggle("is-pass", ok);
        checkResult.classList.toggle("is-fail", !ok);
      }
      if (ok) {
        completed.add(current);
        saveProgress(Array.from(completed).sort((a, b) => a - b));
        updateProgressUI();
      }
      switchTab("check");
    }

    stepBtns.forEach((btn) => {
      btn.addEventListener("click", () => {
        loadStep(Number(btn.getAttribute("data-tour-step")) || 0, true);
      });
    });

    tabBtns.forEach((btn, idx) => {
      btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tour-tab")));
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
          ev.preventDefault();
          const dir = ev.key === "ArrowRight" ? 1 : -1;
          const next = (idx + dir + tabBtns.length) % tabBtns.length;
          switchTab(tabBtns[next].getAttribute("data-tour-tab"));
          tabBtns[next].focus();
        }
      });
    });

    if (runBtn) runBtn.addEventListener("click", () => runQuery(true));
    if (checkBtn) checkBtn.addEventListener("click", checkCurrentStep);
    if (hintBtn) {
      hintBtn.addEventListener("click", () => {
        if (hintBox) hintBox.hidden = !hintBox.hidden;
      });
    }
    if (resetBtn) resetBtn.addEventListener("click", () => loadStep(current, true));
    if (prevBtn) prevBtn.addEventListener("click", () => loadStep(current - 1, true));
    if (nextBtn) nextBtn.addEventListener("click", () => loadStep(current + 1, true));

    if (editor) {
      editor.addEventListener("keydown", (ev) => {
        if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
          ev.preventDefault();
          runQuery(true);
        }
      });
    }

    updateProgressUI();
    loadStep(0, true);
  });
})();

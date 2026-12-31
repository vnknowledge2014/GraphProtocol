# Cổng Tài liệu Đa trang & Lab Tương tác Graph Agent Protocol (Tiếng Việt · [English](README.md))

Bộ **website tài liệu, Hình động, Tour GAP, Bách khoa Wiki, Skill AI Agent & Học viện song ngữ 56 trang** (28 trang Tiếng Anh + 28 trang Tiếng Việt đồng bộ 1-1 tại [`vi/`](vi/index.html)):

- **8 nhóm chuyên mục / 28 trang mỗi ngôn ngữ:** Bắt đầu (Tổng quan, [5 Hình động](vi/getting-started/visual-primers.html), [Tour of GAP](vi/getting-started/tour-of-gap.html), Khởi chạy nhanh, Cài đặt & SDK, Đa Chế độ / Cache / Embeddings / PQC), **Kiến thức Nền tảng** ([Nhập môn GraphQL & GAP](vi/learn/graphql-and-gap-basics.html), Tham số/Mutation/Nối nhánh), **Học viện GAP** ([Danh mục Học viện](vi/academy/index.html) + 4 khóa học ShopOps / 16 bài học), **Kiến trúc Cốt lõi**, **Kết nối Dữ liệu** (`11` NGC adapters / `13` giao thức hợp nhất), **Tích hợp AI Agent & Skill** (MCP/A2A/AG-UI, HTTP/3 + System-1 v2, và [Trang Tải Skill AI Agent](vi/agents/agent-skill.html) đóng gói sẵn [`gap-protocol.zip`](skills/gap-protocol.zip)), **Bảo mật Zero-Trust**, **Phòng Lab Tương tác**, **Bách khoa Wiki** ([Khái niệm, Bản đồ Tri thức & 54 ADR](vi/wiki/index.html), [49 Mã lỗi `GAP_*` & 38 Crates](vi/wiki/errors-and-crates.html)) và **Tra cứu & Vận hành** (22 lệnh CLI gồm `exec`/`ls`/`search`/`schema`/`decide`/`hub`/`receipt`, M8–M18 / `v1.4.1`).
- **Biên dịch & kiểm định tự động:** Sinh từ [`web/site_src/`](site_src/nav.py) qua `python3 web/build_site.py` (kèm kiểm định hình học SVG `python3 web/build_site.py --check`), xuất [`llms.txt`](llms.txt), `robots.txt`, `sitemap.xml`, `skills/gap-protocol.zip`, tìm kiếm toàn site (`search-index.vi.js` / `search-index.en.js`), nút **Sao chép Markdown** & copy snippet, mục lục Scrollspy và [`vi.html`](vi.html).

Truy cập bản công khai trực tuyến:
- **Tiếng Việt:** [https://vnknowledge2014.github.io/omni-graph-protocol/vi/](https://vnknowledge2014.github.io/omni-graph-protocol/vi/) (hoặc [`/vi.html`](https://vnknowledge2014.github.io/omni-graph-protocol/vi.html))
- **English:** [https://vnknowledge2014.github.io/omni-graph-protocol/](https://vnknowledge2014.github.io/omni-graph-protocol/)
- **Gói Skill cho AI Agent:** [`https://vnknowledge2014.github.io/omni-graph-protocol/skills/gap-protocol.zip`](https://vnknowledge2014.github.io/omni-graph-protocol/skills/gap-protocol.zip)

## 1. Tạo lại & Kiểm tra Cổng Tài liệu Tĩnh

```bash
python3 web/build_site.py
python3 web/build_site.py --check
```

## 2. Chạy chế độ Lab Thực hành Sống (`gap serve` + MCP/GraphQL thật)

Từ thư mục gốc của repository:

```bash
python3 web/serve.py --port 8787
```

Sau đó mở `http://127.0.0.1:8787/vi/` (hoặc `http://127.0.0.1:8787/` cho bản Tiếng Anh), vào `/vi/lab/playground.html` và bấm nút **Bật Lab Thực Hành (`gap serve`)** để máy chủ tự động khởi chạy Walking Skeleton cục bộ trên cổng nội bộ, gửi request GraphQL, MCP `2026-07-28` thật hoặc xem `--help` từ binary `./target/dist/gap`.

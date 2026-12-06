import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Locale } from "../i18n";
import overviewDoc from "../../docs/01-project-overview.md?raw";
import userGuideDoc from "../../docs/02-user-guide.md?raw";
import techArchDoc from "../../docs/03-tech-architecture.md?raw";
import skillsDoc from "../../docs/04-engineering-skills.md?raw";

export interface ProjectDocItem {
  readonly id: string;
  readonly filePath: string;
  readonly tabLabelVi: string;
  readonly tabLabelEn: string;
  readonly shortCode: string;
  readonly content: string;
}

export const PROJECT_DOCS_ITEMS: readonly ProjectDocItem[] = [
  {
    id: "overview",
    filePath: "docs/01-project-overview.md",
    tabLabelVi: "01 Tổng Quan",
    tabLabelEn: "01 Overview",
    shortCode: "01",
    content: overviewDoc,
  },
  {
    id: "user-guide",
    filePath: "docs/02-user-guide.md",
    tabLabelVi: "02 Hướng Dẫn",
    tabLabelEn: "02 User Guide",
    shortCode: "02",
    content: userGuideDoc,
  },
  {
    id: "tech-architecture",
    filePath: "docs/03-tech-architecture.md",
    tabLabelVi: "03 Công Nghệ",
    tabLabelEn: "03 Tech Stack",
    shortCode: "03",
    content: techArchDoc,
  },
  {
    id: "engineering-skills",
    filePath: "docs/04-engineering-skills.md",
    tabLabelVi: "04 Kỹ Năng",
    tabLabelEn: "04 Skills",
    shortCode: "04",
    content: skillsDoc,
  },
] as const;

export type MarkdownBlock =
  | { readonly type: "heading"; readonly level: 1 | 2 | 3 | 4; readonly text: string; readonly slug: string }
  | { readonly type: "paragraph"; readonly text: string }
  | { readonly type: "blockquote"; readonly lines: readonly string[] }
  | { readonly type: "code"; readonly language: string; readonly code: string }
  | { readonly type: "ul"; readonly items: readonly string[] }
  | { readonly type: "ol"; readonly items: readonly string[] }
  | { readonly type: "table"; readonly headers: readonly string[]; readonly rows: readonly (readonly string[])[] }
  | { readonly type: "hr" };

export interface TocHeading {
  readonly level: 2 | 3;
  readonly text: string;
  readonly slug: string;
}

export function isSafeDocUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  return (
    trimmed.startsWith("https://") ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("./") ||
    trimmed.startsWith("#")
  );
}

function slugifyHeading(text: string, index: number): string {
  const normalized = text
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return normalized ? `sec-${index}-${normalized.slice(0, 42)}` : `sec-${index}`;
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((cell) => cell.trim());
}

function isTableSeparatorLine(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes("|") || !trimmed.includes("-")) return false;
  const cells = splitTableRow(trimmed);
  return cells.length >= 2 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

export function parseMarkdownBlocks(rawMarkdown: string): MarkdownBlock[] {
  const cleaned = rawMarkdown.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
  const lines = cleaned.split("\n");
  const blocks: MarkdownBlock[] = [];
  let i = 0;
  let headingCounter = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith("```")) {
      const language = trimmed.slice(3).trim() || "text";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      blocks.push({ type: "code", language, code: codeLines.join("\n") });
      continue;
    }

    // Horizontal rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ type: "hr" });
      i += 1;
      continue;
    }

    // ATX Headings (# .. ####)
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1].length as 1 | 2 | 3 | 4;
      const text = headingMatch[2].trim();
      headingCounter += 1;
      blocks.push({
        type: "heading",
        level,
        text,
        slug: slugifyHeading(text, headingCounter),
      });
      i += 1;
      continue;
    }

    // GFM Pipe Table
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      isTableSeparatorLine(lines[i + 1])
    ) {
      const headers = splitTableRow(trimmed);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length) {
        const rowLine = lines[i].trim();
        if (!rowLine || !rowLine.includes("|")) break;
        rows.push(splitTableRow(rowLine));
        i += 1;
      }
      blocks.push({ type: "table", headers, rows });
      continue;
    }

    // Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({ type: "blockquote", lines: quoteLines });
      continue;
    }

    // Unordered list
    if (/^[-*]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*]\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ul", items });
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ""));
        i += 1;
      }
      blocks.push({ type: "ol", items });
      continue;
    }

    // Paragraph (join consecutive plain text lines)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i].trim();
      if (
        !cur ||
        cur.startsWith("```") ||
        cur.startsWith(">") ||
        /^(#{1,4})\s+/.test(cur) ||
        /^(-{3,}|\*{3,}|_{3,})$/.test(cur) ||
        /^[-*]\s+/.test(cur) ||
        /^\d+\.\s+/.test(cur) ||
        (cur.includes("|") && i + 1 < lines.length && isTableSeparatorLine(lines[i + 1]))
      ) {
        break;
      }
      paraLines.push(cur);
      i += 1;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: "paragraph", text: paraLines.join(" ") });
    } else {
      i += 1;
    }
  }

  return blocks;
}

function stripMarkdownInline(text: string): string {
  return text
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1");
}

export function extractTocHeadings(blocks: readonly MarkdownBlock[]): TocHeading[] {
  const out: TocHeading[] = [];
  for (const b of blocks) {
    if (b.type === "heading" && (b.level === 2 || b.level === 3)) {
      out.push({ level: b.level, text: stripMarkdownInline(b.text), slug: b.slug });
    }
  }
  return out;
}

function renderInlineNodes(text: string, keyPrefix: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*|\[[^\]]+\]\([^)]+\))/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null = tokenRe.exec(text);
  let partIdx = 0;

  while (match !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }

    const token = match[0];
    const key = `${keyPrefix}-${partIdx}`;
    partIdx += 1;

    if (token.startsWith("`") && token.endsWith("`")) {
      nodes.push(
        <code key={key} className="docs-inline-code">
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith("**") && token.endsWith("**")) {
      nodes.push(
        <strong key={key} className="docs-strong">
          {renderInlineNodes(token.slice(2, -2), `${key}-b`)}
        </strong>,
      );
    } else if (token.startsWith("*") && token.endsWith("*")) {
      nodes.push(
        <em key={key} className="docs-em">
          {token.slice(1, -1)}
        </em>,
      );
    } else if (token.startsWith("[")) {
      const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(token);
      if (linkMatch) {
        const [, label, href] = linkMatch;
        if (isSafeDocUrl(href)) {
          const isExternal = href.startsWith("http://") || href.startsWith("https://");
          nodes.push(
            <a
              key={key}
              href={href}
              className="docs-link"
              target={isExternal ? "_blank" : undefined}
              rel={isExternal ? "noopener noreferrer" : undefined}
            >
              {label}
            </a>,
          );
        } else {
          nodes.push(label);
        }
      } else {
        nodes.push(token);
      }
    }

    lastIndex = match.index + token.length;
    match = tokenRe.exec(text);
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }

  return nodes;
}

export interface ProjectDocsDrawerProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly locale: Locale;
}

export const ProjectDocsDrawer: React.FC<ProjectDocsDrawerProps> = ({
  open,
  onClose,
  locale,
}) => {
  const [activeIndex, setActiveIndex] = useState<number>(0);
  const [copiedState, setCopiedState] = useState<"idle" | "copied" | "error">("idle");
  const [activeSlug, setActiveSlug] = useState<string | null>(null);
  const contentScrollRef = useRef<HTMLDivElement | null>(null);

  const activeDoc = PROJECT_DOCS_ITEMS[activeIndex] ?? PROJECT_DOCS_ITEMS[0];

  const blocks = useMemo(() => parseMarkdownBlocks(activeDoc.content), [activeDoc.content]);
  const tocHeadings = useMemo(() => extractTocHeadings(blocks), [blocks]);

  // Pause background WebGL2 runtime while Docs Reader is open (0% GPU burn)
  useEffect(() => {
    if (!open || typeof window === "undefined") return;
    window.dispatchEvent(new CustomEvent("tvt:pause-bg-webgl", { detail: { paused: true } }));
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const handleKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);

    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      document.body.style.overflow = prevOverflow;
      window.dispatchEvent(new CustomEvent("tvt:pause-bg-webgl", { detail: { paused: false } }));
    };
  }, [open, onClose]);

  useEffect(() => {
    setCopiedState("idle");
    setActiveSlug(tocHeadings[0]?.slug ?? null);
    if (contentScrollRef.current) {
      contentScrollRef.current.scrollTop = 0;
    }
  }, [activeIndex, tocHeadings]);

  const handleCopyMarkdown = useCallback(async () => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(activeDoc.content);
        setCopiedState("copied");
        window.setTimeout(() => setCopiedState("idle"), 2000);
        return;
      }
      setCopiedState("error");
    } catch {
      setCopiedState("error");
    }
  }, [activeDoc.content]);

  const handleJumpToSection = useCallback((slug: string) => {
    setActiveSlug(slug);
    const rootEl = contentScrollRef.current;
    if (!rootEl) return;
    const target = rootEl.querySelector(`[data-doc-slug="${slug}"]`);
    if (target && typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, []);

  if (!open || typeof document === "undefined") {
    return null;
  }

  const byteSize = new TextEncoder().encode(activeDoc.content).length;
  const kbLabel = `${(byteSize / 1024).toFixed(1)} KB`;

  const drawerContent = (
    <div
      className="docs-modal-backdrop"
      role="presentation"
      onClick={(ev) => {
        if (ev.target === ev.currentTarget) {
          onClose();
        }
      }}
    >
      <section
        className="docs-modal-shell"
        data-testid="project-docs-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={
          locale === "vi"
            ? "Hồ Sơ Tài Liệu Kỹ Thuật STRATOS eBPF Mesh"
            : "STRATOS eBPF Mesh Engineering Documentation Dossier"
        }
      >
        {/* Top Header */}
        <header className="docs-modal-header">
          <div className="docs-header-title-wrap">
            <span className="brand-dot" />
            <div>
              <div className="docs-header-kicker mono">
                {locale === "vi"
                  ? "HỒ SƠ KỸ THUẬT // STRATOS EBPF MESH V3.0"
                  : "ENGINEERING DOSSIER // STRATOS EBPF MESH V3.0"}
              </div>
              <div className="docs-header-file mono">{activeDoc.filePath}</div>
            </div>
          </div>

          <div className="docs-header-actions">
            <span className="docs-gpu-badge mono">
              {locale === "vi" ? "WEBGL NỀN: TẠM DỪNG" : "BG WEBGL: PAUSED"}
            </span>
            <button
              type="button"
              className={`docs-action-btn mono ${copiedState === "copied" ? "copied" : ""}`}
              onClick={handleCopyMarkdown}
              data-testid="project-docs-copy"
            >
              {copiedState === "copied"
                ? locale === "vi"
                  ? "ĐÃ SAO CHÉP"
                  : "COPIED MD"
                : locale === "vi"
                  ? "SAO CHÉP MD"
                  : "COPY MD"}
            </button>
            <button
              type="button"
              className="docs-close-btn mono"
              onClick={onClose}
              data-testid="project-docs-close"
              aria-label={locale === "vi" ? "Đóng tài liệu" : "Close documentation"}
            >
              ESC // {locale === "vi" ? "ĐÓNG" : "CLOSE"}
            </button>
          </div>
        </header>

        {/* 4 Standalone Document Tabs */}
        <nav
          className="docs-tab-bar"
          role="tablist"
          aria-label={locale === "vi" ? "Danh mục 4 tài liệu dự án" : "Project documentation tabs"}
        >
          {PROJECT_DOCS_ITEMS.map((doc, idx) => {
            const isActive = idx === activeIndex;
            return (
              <button
                key={doc.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                data-testid={`project-docs-tab-${idx}`}
                className={`docs-tab-btn mono ${isActive ? "active" : ""}`}
                onClick={() => setActiveIndex(idx)}
              >
                {locale === "vi" ? doc.tabLabelVi : doc.tabLabelEn}
              </button>
            );
          })}
        </nav>

        {/* Body: Sticky Quick Section Jump + Pure React JSX Markdown Article */}
        <div className="docs-modal-body">
          <aside
            className="docs-toc-rail"
            aria-label={locale === "vi" ? "Mục lục nhanh" : "Quick Section Jump"}
          >
            <div className="docs-toc-head mono">
              {locale === "vi" ? "MỤC LỤC NHANH" : "QUICK SECTION JUMP"}
            </div>
            <div className="docs-toc-list">
              {tocHeadings.map((h) => (
                <button
                  key={h.slug}
                  type="button"
                  className={`docs-toc-item ${h.level === 3 ? "sub" : ""} ${
                    activeSlug === h.slug ? "active" : ""
                  }`}
                  onClick={() => handleJumpToSection(h.slug)}
                >
                  {h.text}
                </button>
              ))}
            </div>
          </aside>

          <article ref={contentScrollRef} className="docs-article-scroll">
            <div className="docs-article-inner">
              {blocks.map((block, bIdx) => {
                const key = `${activeDoc.id}-blk-${bIdx}`;
                switch (block.type) {
                  case "heading": {
                    const children = renderInlineNodes(block.text, key);
                    if (block.level === 1) {
                      return (
                        <h1 key={key} className="docs-h1" data-doc-slug={block.slug}>
                          {children}
                        </h1>
                      );
                    }
                    if (block.level === 2) {
                      return (
                        <h2 key={key} className="docs-h2" data-doc-slug={block.slug}>
                          {children}
                        </h2>
                      );
                    }
                    if (block.level === 3) {
                      return (
                        <h3 key={key} className="docs-h3" data-doc-slug={block.slug}>
                          {children}
                        </h3>
                      );
                    }
                    return (
                      <h4 key={key} className="docs-h4" data-doc-slug={block.slug}>
                        {children}
                      </h4>
                    );
                  }

                  case "hr":
                    return <hr key={key} className="docs-hr" />;

                  case "blockquote":
                    return (
                      <blockquote key={key} className="docs-blockquote">
                        {block.lines.map((ql, qIdx) => (
                          <p key={`${key}-q-${qIdx}`}>
                            {renderInlineNodes(ql, `${key}-q-${qIdx}`)}
                          </p>
                        ))}
                      </blockquote>
                    );

                  case "code":
                    return (
                      <div key={key} className="docs-code-card">
                        <div className="docs-code-lang mono">{block.language}</div>
                        <pre className="docs-code-pre mono">
                          <code>{block.code}</code>
                        </pre>
                      </div>
                    );

                  case "table":
                    return (
                      <div key={key} className="docs-table-wrap">
                        <table className="docs-table">
                          <thead>
                            <tr>
                              {block.headers.map((th, thIdx) => (
                                <th key={`${key}-th-${thIdx}`}>
                                  {renderInlineNodes(th, `${key}-th-${thIdx}`)}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody>
                            {block.rows.map((row, rIdx) => (
                              <tr key={`${key}-tr-${rIdx}`}>
                                {row.map((cell, cIdx) => (
                                  <td key={`${key}-td-${rIdx}-${cIdx}`}>
                                    {renderInlineNodes(cell, `${key}-td-${rIdx}-${cIdx}`)}
                                  </td>
                                ))}
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    );

                  case "ul":
                    return (
                      <ul key={key} className="docs-list">
                        {block.items.map((item, itIdx) => (
                          <li key={`${key}-li-${itIdx}`}>
                            {renderInlineNodes(item, `${key}-li-${itIdx}`)}
                          </li>
                        ))}
                      </ul>
                    );

                  case "ol":
                    return (
                      <ol key={key} className="docs-list ordered">
                        {block.items.map((item, itIdx) => (
                          <li key={`${key}-oli-${itIdx}`}>
                            {renderInlineNodes(item, `${key}-oli-${itIdx}`)}
                          </li>
                        ))}
                      </ol>
                    );

                  case "paragraph":
                    return (
                      <p key={key} className="docs-p">
                        {renderInlineNodes(block.text, key)}
                      </p>
                    );
                }
              })}
            </div>
          </article>
        </div>

        {/* Footer Meta */}
        <footer className="docs-modal-footer mono">
          <span>
            {activeDoc.filePath} · {kbLabel} · {tocHeadings.length}{" "}
            {locale === "vi" ? "mục" : "sections"}
          </span>
          <span>
            {locale === "vi"
              ? "Trình kết xuất React JSX thuần · Bảo vệ OWASP Strict CSP"
              : "Pure React JSX Renderer · OWASP Strict CSP Compliant"}
          </span>
        </footer>
      </section>
    </div>
  );

  return createPortal(drawerContent, document.body);
};

export default ProjectDocsDrawer;

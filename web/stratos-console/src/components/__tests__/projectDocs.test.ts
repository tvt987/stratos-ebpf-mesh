import { describe, expect, it } from "vitest";
import appSrc from "../../App.tsx?raw";
import drawerSrc from "../ProjectDocsDrawer.tsx?raw";
import stylesSrc from "../../styles/stratos.css?raw";
import {
  PROJECT_DOCS_ITEMS,
  extractTocHeadings,
  isSafeDocUrl,
  parseMarkdownBlocks,
} from "../ProjectDocsDrawer";

const UI_EMOJI_AND_DINGBAT_RE = /[\u{1F300}-\u{1FAFF}\u2600-\u27BF]|\p{Extended_Pictographic}/u;
const FORBIDDEN_HTML_RE =
  /<\s*(script|iframe|object|embed|img)\b|\bonerror\s*=|\bonload\s*=|javascript:/i;

describe("Wave 18 STRATOS eBPF Mesh Documentation Dossier & Interactive Reader", () => {
  it("loads all 4 standalone bilingual markdown files non-empty with accurate file paths", () => {
    expect(PROJECT_DOCS_ITEMS).toHaveLength(4);
    expect(PROJECT_DOCS_ITEMS.map((d) => d.filePath)).toEqual([
      "docs/01-project-overview.md",
      "docs/02-user-guide.md",
      "docs/03-tech-architecture.md",
      "docs/04-engineering-skills.md",
    ]);

    for (const doc of PROJECT_DOCS_ITEMS) {
      const byteLen = new TextEncoder().encode(doc.content).length;
      expect(byteLen, `${doc.filePath} should be substantial`).toBeGreaterThan(3000);
      expect(doc.tabLabelVi.length).toBeGreaterThan(4);
      expect(doc.tabLabelEn.length).toBeGreaterThan(4);
    }
  });

  it("grounds all 4 documents in factual codebase subsystems and invariants", () => {
    const [overview, guide, arch, skills] = PROJECT_DOCS_ITEMS.map((d) => d.content);

    // 01 Overview
    expect(overview).toContain("STRATOS eBPF MESH");
    expect(overview).toContain("BPF_PROG_TYPE_SK_MSG");
    expect(overview).toContain("XDP_DROP");
    expect(overview).toContain("Tetragon");
    expect(overview).toContain("Maglev");
    expect(overview).toContain("XdpOpticalTurretAlpha");
    expect(overview).toContain("AfXdpDmaShuttles");
    expect(overview).not.toContain("KernelSystemsEngineer");
    expect(overview).toContain("golden_vectors.json");

    // 02 User Guide
    expect(guide).toContain("Hero Bench");
    expect(guide).toContain("XDP Cutaway");
    expect(guide).toContain("ebpf_verify");
    expect(guide).toContain("xdp_40m_drop");
    expect(guide).toContain("af_xdp_bypass");
    expect(guide).toContain("sub_us_lock");
    expect(guide).toContain("DeepWorkbench");

    // 03 Tech Architecture
    expect(arch).toContain("18.3.1");
    expect(arch).toContain("0.169.0");
    expect(arch).toContain("5.4.11");
    expect(arch).toContain("PacketStreamBusGLSL");
    expect(arch).toContain("AirlockGateShockwaveGLSL");
    expect(arch).toContain("StudioStageRuntime");
    expect(arch).toContain("tvt:pause-bg-webgl");
    expect(arch).toContain("Content-Security-Policy");
    expect(arch).toContain("PointLight");

    // 04 Engineering Skills
    expect(skills).toContain("NSDI 2016");
    expect(skills).toContain("proceduralPbrFoundry.ts");
    expect(skills).toContain("DisposableRegistry");
    expect(skills).toContain("ci-and-deploy.yml");
  });

  it("enforces zero UI emojis, zero dingbats, and zero HTML injection tags across all 4 markdown docs", () => {
    for (const doc of PROJECT_DOCS_ITEMS) {
      expect(
        UI_EMOJI_AND_DINGBAT_RE.test(doc.content),
        `Forbidden emoji/dingbat found in ${doc.filePath}`,
      ).toBe(false);
      expect(
        FORBIDDEN_HTML_RE.test(doc.content),
        `Forbidden HTML/XSS pattern found in ${doc.filePath}`,
      ).toBe(false);
    }
  });

  it("parses headings, tables, lists, and code blocks cleanly across every document", () => {
    for (const doc of PROJECT_DOCS_ITEMS) {
      const blocks = parseMarkdownBlocks(doc.content);
      const toc = extractTocHeadings(blocks);
      expect(blocks.some((b) => b.type === "heading" && b.level === 1)).toBe(true);
      expect(blocks.some((b) => b.type === "table")).toBe(true);
      expect(toc.length).toBeGreaterThanOrEqual(4);
      const slugs = new Set(toc.map((t) => t.slug));
      expect(slugs.size).toBe(toc.length);
    }
  });

  it("sanitizes markdown links strictly against unsafe URL protocols", () => {
    expect(isSafeDocUrl("https://github.com/tvt987/stratos-ebpf-mesh")).toBe(true);
    expect(isSafeDocUrl("http://localhost:8080/health")).toBe(true);
    expect(isSafeDocUrl("./ADR-001-eBPF-Sockmap-And-XDP-Mitigation.md")).toBe(true);
    expect(isSafeDocUrl("#overview")).toBe(true);

    expect(isSafeDocUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeDocUrl("data:text/html,<script>alert(1)</script>")).toBe(false);
    expect(isSafeDocUrl("vbscript:msgbox(1)")).toBe(false);
    expect(isSafeDocUrl("")).toBe(false);
  });

  it("enforces pure React JSX drawer architecture, lazy loading, WebGL pause, and zero backdrop-filter", () => {
    expect(appSrc).toContain('import("./components/ProjectDocsDrawer")');
    expect(appSrc).toContain('data-testid="project-docs-launcher"');
    expect(drawerSrc).toContain("createPortal");
    expect(drawerSrc).toContain('data-testid="project-docs-drawer"');
    expect(drawerSrc).toContain("tvt:pause-bg-webgl");
    expect(drawerSrc).not.toMatch(/backdrop-filter/i);
    expect(stylesSrc).not.toMatch(/backdrop-filter/i);
    expect(UI_EMOJI_AND_DINGBAT_RE.test(drawerSrc)).toBe(false);
  });
});

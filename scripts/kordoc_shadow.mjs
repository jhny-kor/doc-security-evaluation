#!/usr/bin/env node
/**
 * Convert kordoc 4.5.x output into K-SecProof DocumentIR JSON.
 *
 * KSECPROOF_KORDOC_PACKAGE points at an unpacked kordoc package directory or
 * its dist/index.js file. The package is intentionally an administrator-
 * supplied sidecar and is not a mandatory Python application dependency.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

const input = process.argv[2];
if (!input) {
  console.error("usage: kordoc_shadow.mjs INPUT");
  process.exit(2);
}

const packageRoot = process.env.KSECPROOF_KORDOC_PACKAGE;
if (!packageRoot) {
  console.error("KSECPROOF_KORDOC_PACKAGE is required");
  process.exit(2);
}

function normalized(value) {
  return String(value ?? "").replace(/\s+/gu, " ").trim();
}

function mime(fileType) {
  return fileType === "pdf"
    ? "application/pdf"
    : fileType === "hwpx"
      ? "application/hwp+zip"
      : "application/x-hwp";
}

function fileType(inputPath, parsed) {
  const candidate = String(parsed?.fileType ?? path.extname(inputPath).slice(1)).toLowerCase();
  return candidate === "pdf" || candidate === "hwp" || candidate === "hwpx" ? candidate : "pdf";
}

function textOf(block) {
  const direct = normalized(block?.text);
  if (direct) return direct;
  return normalized((block?.children ?? []).map(textOf).filter(Boolean).join(" "));
}

function locator(block, type, order, tableIndex = null) {
  const result = { format: type, block_order: order };
  if (Number.isInteger(block?.pageNumber)) {
    result.page = { number: block.pageNumber, is_hint: true };
  }
  if (tableIndex !== null) result.table = { table_index: tableIndex };
  return result;
}

function tableBlock(block, type, order, tableIndex, parserVersion) {
  const table = block?.table ?? {};
  const rows = Number.isInteger(table.rows) ? table.rows : (table.cells?.length ?? 0);
  const sourceRows = Array.isArray(table.cells) ? table.cells : [];
  const cells = [];
  sourceRows.forEach((row, rowIndex) => {
    const rowCells = Array.isArray(row) ? row : [row];
    rowCells.forEach((cell, colIndex) => {
      if (!cell) return;
      const value = normalized(cell.text ?? (cell.blocks ?? []).map(textOf).join(" "));
      cells.push({
        cell_id: `kordoc-${order}-cell-${rowIndex}-${colIndex}`,
        row: Number.isInteger(cell.row) ? cell.row : rowIndex,
        col: Number.isInteger(cell.col) ? cell.col : colIndex,
        row_span: Number.isInteger(cell.rowSpan) ? Math.max(1, cell.rowSpan) : 1,
        col_span: Number.isInteger(cell.colSpan) ? Math.max(1, cell.colSpan) : 1,
        block_ids: [],
        raw_text: value,
        normalized_text: value,
        is_header: cell.isHeader === true,
      });
    });
  });
  const rawText = cells.map((cell) => cell.raw_text).join("\n");
  return {
    block_id: `kordoc-block-${order}`,
    kind: "table",
    order,
    raw_text: rawText,
    normalized_text: normalized(rawText),
    locator: locator(block, type, order, tableIndex),
    provenance: {
      parser_id: "kordoc-shadow",
      parser_version: parserVersion,
      extraction_path: `blocks[${order}].table`,
    },
    table: { rows: Math.max(0, rows), cols: Math.max(0, table.cols ?? 0), cells },
  };
}

try {
  const packageEntry = packageRoot.endsWith(".js")
    ? packageRoot
    : path.join(packageRoot, "dist", "index.js");
  const kordoc = await import(pathToFileURL(path.resolve(packageEntry)).href);
  const data = await fs.readFile(input);
  const parsed = await kordoc.parse(data);
  if (!parsed?.success) throw new Error(parsed?.error ?? "kordoc parse failed");
  const type = fileType(input, parsed);
  const version = String(process.env.KSECPROOF_KORDOC_UPSTREAM_COMMIT ?? "4.5.x");
  const digest = crypto.createHash("sha256").update(data).digest("hex");
  const blocks = [];
  const warnings = [];
  let tableIndex = 0;
  for (const [order, source] of (parsed.blocks ?? []).entries()) {
    const sourceType = String(source?.type ?? "unknown");
    if (sourceType === "table") {
      blocks.push(tableBlock(source, type, order, tableIndex, version));
      tableIndex += 1;
      continue;
    }
    const mappedKind = { paragraph: "paragraph", heading: "heading", list: "list" }[sourceType];
    if (mappedKind) {
      const text = textOf(source);
      if (!text) continue;
      blocks.push({
        block_id: `kordoc-block-${order}`,
        kind: mappedKind,
        order,
        raw_text: text,
        normalized_text: text,
        locator: locator(source, type, order),
        provenance: {
          parser_id: "kordoc-shadow",
          parser_version: version,
          extraction_path: `blocks[${order}]`,
        },
      });
      continue;
    }
    warnings.push({
      code: "SHADOW_UNSUPPORTED_BLOCK",
      severity: "ERROR",
      message: `kordoc shadow parser가 지원하지 않는 블록을 반환했습니다: ${sourceType}`,
      locator: locator(source, type, order),
      recoverable: false,
      review_policy: "CONTROL_REVIEW",
    });
  }
  for (const [index, warning] of (parsed.warnings ?? []).entries()) {
    const value = typeof warning === "string" ? warning : warning?.message ?? "kordoc warning";
    warnings.push({
      code: `KORDOC_${String(warning?.code ?? "WARNING").replace(/[^A-Za-z0-9_]/g, "_")}`,
      severity: "WARN",
      message: String(value),
      recoverable: true,
      review_policy: "CONTROL_REVIEW",
      affected_block_ids: [],
      warning_id: crypto.createHash("sha256").update(`${index}:${value}`).digest("hex").slice(0, 32),
    });
  }
  if (!blocks.length) {
    warnings.push({
      code: "SHADOW_EMPTY_DOCUMENT",
      severity: "ERROR",
      message: "kordoc shadow parser가 본문 블록을 반환하지 않았습니다.",
      recoverable: false,
      review_policy: "CONTROL_REVIEW",
    });
  }
  const documentId = `${digest.slice(0, 8)}-${digest.slice(8, 12)}-${digest.slice(12, 16)}-${digest.slice(16, 20)}-${digest.slice(20, 32)}`;
  process.stdout.write(JSON.stringify({
    schema_version: "1.1.0",
    document_id: documentId,
    evidence_version_id: process.env.KSECPROOF_SHADOW_EVIDENCE_VERSION_ID ?? crypto.randomUUID(),
    source: {
      file_name: path.basename(input),
      mime_type: mime(type),
      file_type: type,
      sha256: digest,
      size_bytes: data.length,
    },
    parser: {
      adapter_id: "kordoc-shadow",
      package_version: version,
      upstream_commit: process.env.KSECPROOF_KORDOC_UPSTREAM_COMMIT ?? null,
      artifact_sha256: process.env.KSECPROOF_KORDOC_ARTIFACT_SHA256 ?? null,
      options_hash: digest,
    },
    metadata: { shadow_source: "kordoc", page_count: parsed.pageCount ?? null },
    blocks,
    warnings,
    statistics: { block_count: blocks.length, warning_count: warnings.length },
    canonical_hash: "",
  }));
} catch (error) {
  console.error(`kordoc shadow parser failed: ${error instanceof Error ? error.message : error}`);
  process.exit(2);
}

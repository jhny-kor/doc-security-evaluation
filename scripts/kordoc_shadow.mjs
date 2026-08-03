#!/usr/bin/env node

/**
 * Convert the pinned kordoc ParseResult into the K-SecProof DocumentIR wire
 * contract. The package path is supplied by the operator; this script never
 * installs packages or invokes a shell.
 */

import { createHash, randomUUID } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const FILE_TYPE = new Set(["hwp", "hwpx", "pdf"]);

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, stable(value[key])]),
    );
  }
  return value;
}

function canonicalHash(value) {
  return sha256(Buffer.from(JSON.stringify(stable(value)), "utf8"));
}

function normalize(value) {
  return String(value ?? "").replace(/\r\n?/g, "\n").trim().split(/\s+/u).filter(Boolean).join(" ");
}

function packageEntry(packagePath) {
  const resolved = isAbsolute(packagePath) ? packagePath : resolve(packagePath);
  if (resolved.endsWith(".js") || resolved.endsWith(".mjs")) return resolved;
  return join(resolved, "dist", "index.js");
}

async function loadKordoc() {
  const packagePath = process.env.KSECPROOF_KORDOC_PACKAGE;
  if (!packagePath) throw new Error("KSECPROOF_KORDOC_PACKAGE is required");
  const entry = packageEntry(packagePath);
  await stat(entry);
  return import(pathToFileURL(entry).href);
}

function locator(block, fileType, order, tableIndex = null) {
  const page = Number.isInteger(block.pageNumber) && block.pageNumber > 0
    ? { number: block.pageNumber, is_hint: true }
    : null;
  const result = {
    format: fileType,
    source_path: fileType === "pdf" ? `page:${block.pageNumber ?? 1}` : `kordoc:${fileType}`,
    block_order: order,
  };
  if (page) result.page = page;
  if (block.bbox && typeof block.bbox === "object") result.bbox = block.bbox;
  if (tableIndex !== null) result.table = { table_index: tableIndex };
  return result;
}

function tableCells(table, order) {
  const rows = Array.isArray(table?.cells) ? table.cells : [];
  const cells = [];
  rows.forEach((row, rowIndex) => {
    const rowCells = Array.isArray(row) ? row : [row];
    rowCells.forEach((cell, colIndex) => {
      const text = normalize(cell?.text ?? "");
      cells.push({
        cell_id: `kordoc-${order}-cell-${rowIndex}-${colIndex}`,
        row: rowIndex,
        col: colIndex,
        row_span: Math.max(1, Number(cell?.rowSpan ?? 1)),
        col_span: Math.max(1, Number(cell?.colSpan ?? 1)),
        raw_text: text,
        normalized_text: text,
        is_header: Boolean(cell?.isHeader) || rowIndex === 0,
      });
    });
  });
  return cells;
}

function blockToIR(block, fileType, order, tableIndex) {
  const kind = block?.type === "heading"
    ? "heading"
    : block?.type === "list"
      ? "list"
      : block?.type === "image"
        ? "image"
        : block?.type === "table"
          ? "table"
          : "paragraph";
  const cells = kind === "table" ? tableCells(block.table, order) : [];
  const text = kind === "table"
    ? cells.map((cell) => cell.raw_text).join("\n")
    : normalize(block?.text ?? "");
  const table = kind === "table"
    ? {
        rows: Math.max(0, Number(block.table?.rows ?? 0)),
        cols: Math.max(0, Number(block.table?.cols ?? 0)),
        cells,
      }
    : null;
  return {
    block_id: `kordoc-block-${order}`,
    kind,
    order,
    raw_text: text,
    normalized_text: normalize(text),
    locator: locator(block, fileType, order, kind === "table" ? tableIndex : null),
    provenance: {
      parser_id: "kordoc-shadow",
      parser_version: process.env.KSECPROOF_KORDOC_VERSION ?? "4.5.0",
      extraction_path: `blocks[${order}]`,
    },
    table,
  };
}

function warningToIR(warning, index) {
  const code = String(warning?.code ?? "KORDOC_WARNING");
  const severity = code === "NEEDS_OCR" || code === "OCR_FAILED" ? "ERROR" : "WARN";
  return {
    warning_id: `00000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`,
    code,
    severity,
    message: String(warning?.message ?? code),
    details: warning && typeof warning === "object" ? warning : {},
    recoverable: severity === "WARN",
    review_policy: severity === "ERROR" ? "CONTROL_REVIEW" : "DOCUMENT_REVIEW",
  };
}

function mimeType(fileType) {
  return fileType === "pdf" ? "application/pdf" : fileType === "hwpx" ? "application/hwp+zip" : "application/x-hwp";
}

async function main() {
  if (process.argv.length !== 3) throw new Error("usage: kordoc_shadow.mjs INPUT");
  const inputPath = process.argv[2];
  const data = await readFile(inputPath);
  const fileSha = sha256(data);
  const kordoc = await loadKordoc();
  const result = await kordoc.parse(data, {
    ocr: false,
    removeHeaderFooter: false,
    keepEmptyCols: true,
    keepEmptyParagraphs: true,
  });
  if (!result?.success) throw new Error(String(result?.error ?? "kordoc parse failed"));
  const fileType = String(result.fileType ?? "unknown");
  if (!FILE_TYPE.has(fileType)) throw new Error(`unsupported kordoc file type: ${fileType}`);
  const blocks = (Array.isArray(result.blocks) ? result.blocks : [])
    .map((block, index) => blockToIR(block, fileType, index, index))
    .filter((block) => block.raw_text || block.table);
  if (!blocks.length) throw new Error("kordoc returned no text blocks");
  const warnings = (Array.isArray(result.warnings) ? result.warnings : []).map(warningToIR);
  const parser = {
    adapter_id: "kordoc-shadow",
    package_version: process.env.KSECPROOF_KORDOC_VERSION ?? String(kordoc.VERSION ?? "4.5.0"),
    upstream_commit: process.env.KSECPROOF_KORDOC_UPSTREAM_COMMIT ?? null,
    artifact_sha256: process.env.KSECPROOF_KORDOC_ARTIFACT_SHA256 ?? null,
    options_hash: canonicalHash({ ocr: false, removeHeaderFooter: false, keepEmptyCols: true, keepEmptyParagraphs: true }),
  };
  const source = {
    file_name: inputPath.split(/[\\/]/u).pop(),
    mime_type: mimeType(fileType),
    file_type: fileType,
    sha256: fileSha,
    size_bytes: data.length,
  };
  const ir = {
    schema_version: "1.1.0",
    document_id: `${fileSha.slice(0, 8)}-${fileSha.slice(8, 12)}-4${fileSha.slice(13, 16)}-8${fileSha.slice(17, 20)}-${fileSha.slice(20, 32)}`,
    evidence_version_id: process.env.KSECPROOF_SHADOW_EVIDENCE_VERSION_ID ?? randomUUID(),
    source,
    parser,
    metadata: {
      ...(result.metadata ?? {}),
      shadow_source: "kordoc",
      page_quality: result.pageQuality ?? [],
    },
    sections: [],
    blocks,
    assets: [],
    warnings,
    statistics: {
      block_count: blocks.length,
      text_block_count: blocks.filter((block) => block.raw_text).length,
      warning_count: warnings.length,
    },
  };
  ir.canonical_hash = canonicalHash({ ...ir, source: { ...source } });
  process.stdout.write(`${JSON.stringify(ir)}\n`);
}

main().catch((error) => {
  process.stderr.write(`kordoc shadow parser failed: ${error.message}\n`);
  process.exitCode = 2;
});

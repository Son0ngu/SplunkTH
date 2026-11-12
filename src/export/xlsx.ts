/**
 * A minimal `.xlsx` writer on Node built-ins: an OOXML workbook inside a ZIP.
 *
 * Every text cell is an inline string. A spreadsheet evaluates a formula only
 * in a cell stored as one, so text taken from telemetry (`=cmd|...`, `+1`,
 * `@SUM(...)`) opens as the text it is. The values themselves are unchanged:
 * an export is a record, and a record does not edit what it holds.
 */

import { crc32, deflateRawSync } from "node:zlib"

export type XlsxCell = string | number

export interface XlsxSheet {
  /** 1 to 31 characters, none of `[ ] : * ? / \`. */
  readonly name: string
  /** The first row is the header: bold, and frozen while the rest scrolls. */
  readonly rows: readonly (readonly XlsxCell[])[]
}

/** The longest text a spreadsheet cell holds. */
export const MAX_CELL_CHARS = 32_767

const XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
const MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
const RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
const DOC_RELS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

export function writeXlsx(sheets: readonly XlsxSheet[]): Buffer {
  if (sheets.length === 0) throw new Error("a workbook needs at least one sheet")
  const names = new Set<string>()
  for (const sheet of sheets) {
    if (!/^[^[\]:*?/\\]{1,31}$/.test(sheet.name) || names.has(sheet.name.toLowerCase())) {
      throw new Error(`invalid or repeated sheet name: ${JSON.stringify(sheet.name)}`)
    }
    names.add(sheet.name.toLowerCase())
  }
  const numbered = sheets.map((sheet, index) => ({ sheet, number: index + 1 }))
  return zip([
    [
      "[Content_Types].xml",
      `${XML_HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
        '<Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
        numbered
          .map(({ number }) => `<Override PartName="/xl/worksheets/sheet${number}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
          .join("") +
        "</Types>",
    ],
    [
      "_rels/.rels",
      `${XML_HEAD}<Relationships xmlns="${RELS}"><Relationship Id="rId1" Type="${DOC_RELS}/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
    ],
    [
      "xl/workbook.xml",
      `${XML_HEAD}<workbook xmlns="${MAIN}" xmlns:r="${DOC_RELS}"><sheets>` +
        numbered.map(({ sheet, number }) => `<sheet name="${escapeXml(sheet.name)}" sheetId="${number}" r:id="rId${number}"/>`).join("") +
        "</sheets></workbook>",
    ],
    [
      "xl/_rels/workbook.xml.rels",
      `${XML_HEAD}<Relationships xmlns="${RELS}">` +
        numbered.map(({ number }) => `<Relationship Id="rId${number}" Type="${DOC_RELS}/worksheet" Target="worksheets/sheet${number}.xml"/>`).join("") +
        `<Relationship Id="rId${sheets.length + 1}" Type="${DOC_RELS}/styles" Target="styles.xml"/></Relationships>`,
    ],
    [
      "xl/styles.xml",
      // Style 0 is plain; style 1 is the bold header.
      `${XML_HEAD}<styleSheet xmlns="${MAIN}"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>` +
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>' +
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
        '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>' +
        "</styleSheet>",
    ],
    ...numbered.map(({ sheet, number }): [string, string] => [`xl/worksheets/sheet${number}.xml`, sheetXml(sheet)]),
  ])
}

function sheetXml(sheet: XlsxSheet): string {
  const rows = sheet.rows
    .map((row, rowIndex) => {
      const cells = row
        .map((cell, columnIndex) => {
          const at = `${columnName(columnIndex)}${rowIndex + 1}`
          const style = rowIndex === 0 ? ' s="1"' : ""
          if (typeof cell === "number" && Number.isFinite(cell)) return `<c r="${at}"${style}><v>${cell}</v></c>`
          const text = cellText(String(cell))
          return text === "" ? "" : `<c r="${at}"${style} t="inlineStr"><is><t xml:space="preserve">${escapeXml(text)}</t></is></c>`
        })
        .join("")
      return `<row r="${rowIndex + 1}">${cells}</row>`
    })
    .join("")
  return (
    `${XML_HEAD}<worksheet xmlns="${MAIN}">` +
    '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>' +
    `<sheetData>${rows}</sheetData></worksheet>`
  )
}

/** Text a cell can hold: well-formed, without the control characters XML forbids, within the cell limit. */
export function cellText(value: string): string {
  const clean = value.replace(
    // control characters, the two non-characters, and a surrogate without its pair
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g,
    "\uFFFD",
  )
  return clean.length <= MAX_CELL_CHARS ? clean : `${clean.slice(0, MAX_CELL_CHARS - 1)}…`
}

function escapeXml(text: string): string {
  return text.replace(/[&<>"]/g, (character) => (character === "&" ? "&amp;" : character === "<" ? "&lt;" : character === ">" ? "&gt;" : "&quot;"))
}

/** 0 is A, 25 is Z, 26 is AA. */
function columnName(index: number): string {
  let name = ""
  for (let rest = index + 1; rest > 0; rest = Math.floor((rest - 1) / 26)) {
    name = String.fromCharCode(65 + ((rest - 1) % 26)) + name
  }
  return name
}

/** A ZIP archive of deflated entries. Names are ASCII; the timestamp is fixed so equal input gives equal bytes. */
function zip(entries: readonly (readonly [name: string, content: string])[]): Buffer {
  const parts: Buffer[] = []
  const directory: Buffer[] = []
  let offset = 0
  for (const [name, content] of entries) {
    const raw = Buffer.from(content, "utf8")
    const packed = deflateRawSync(raw)
    const file = Buffer.from(name, "ascii")
    const shared = Buffer.alloc(26)
    shared.writeUInt16LE(20, 0) // version needed
    shared.writeUInt16LE(0, 2) // flags
    shared.writeUInt16LE(8, 4) // deflate
    shared.writeUInt16LE(0, 6) // time
    shared.writeUInt16LE(0x21, 8) // date: 1980-01-01
    shared.writeUInt32LE(crc32(raw), 10)
    shared.writeUInt32LE(packed.length, 14)
    shared.writeUInt32LE(raw.length, 18)
    shared.writeUInt16LE(file.length, 22)
    shared.writeUInt16LE(0, 24) // extra length
    const local = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), shared, file, packed])
    const tail = Buffer.alloc(14) // comment length, disk and attributes stay 0
    tail.writeUInt32LE(offset, 10) // where this entry's local header starts
    directory.push(Buffer.concat([Buffer.from([0x50, 0x4b, 0x01, 0x02, 20, 0]), shared, tail, file]))
    parts.push(local)
    offset += local.length
  }
  const directoryBytes = Buffer.concat(directory)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(directoryBytes.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...parts, directoryBytes, end])
}

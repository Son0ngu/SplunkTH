/**
 * The workbook writer, checked by reading back what it wrote: the archive's
 * directory and checksums, then the sheet XML a spreadsheet program parses.
 */

import assert from "node:assert/strict"
import { describe, it } from "node:test"

import { MAX_CELL_CHARS, cellText, writeXlsx } from "../src/export/xlsx.ts"
import { unzip } from "./support/unzip.ts"

const sheetOf = (rows: readonly (readonly (string | number)[])[]): string =>
  unzip(writeXlsx([{ name: "Data", rows }])).get("xl/worksheets/sheet1.xml") ?? ""

describe("the xlsx writer", () => {
  it("writes the parts a workbook needs, one worksheet per sheet, in order", () => {
    const files = unzip(writeXlsx([{ name: "Summary", rows: [["Field", "Value"]] }, { name: "Trace", rows: [["Line"]] }]))
    assert.deepEqual([...files.keys()], [
      "[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml",
      "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml",
    ])
    assert.match(files.get("xl/workbook.xml") ?? "", /<sheet name="Summary" sheetId="1" r:id="rId1"\/><sheet name="Trace" sheetId="2" r:id="rId2"\/>/)
    assert.match(files.get("xl/_rels/workbook.xml.rels") ?? "", /Id="rId2"[^>]*Target="worksheets\/sheet2\.xml"/)
    assert.match(files.get("[Content_Types].xml") ?? "", /PartName="\/xl\/worksheets\/sheet2\.xml"/)
  })

  it("stores text inline and numbers as numbers, with the header row styled and frozen", () => {
    const xml = sheetOf([["Entity", "Count"], ["203.0.113.7", 21000]])
    assert.match(xml, /<c r="A1" s="1" t="inlineStr"><is><t xml:space="preserve">Entity<\/t><\/is><\/c>/)
    assert.match(xml, /<c r="A2" t="inlineStr"><is><t xml:space="preserve">203\.0\.113\.7<\/t><\/is><\/c><c r="B2"><v>21000<\/v><\/c>/)
    assert.match(xml, /<pane ySplit="1" topLeftCell="A2"/)
  })

  it("never writes a formula: text that starts like one stays text", () => {
    const hostile = ["=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(1+1)", "=HYPERLINK(\"http://x\",\"y\")"]
    const xml = sheetOf([["Value"], ...hostile.map((value) => [value])])
    assert.doesNotMatch(xml, /<f>|<f /)
    assert.equal((xml.match(/t="inlineStr"/g) ?? []).length, hostile.length + 1)
    assert.ok(xml.includes("=cmd|' /C calc'!A0"), "the value is kept as it was")
    assert.ok(xml.includes("=HYPERLINK(&quot;http://x&quot;,&quot;y&quot;)"))
  })

  it("escapes markup and replaces what XML cannot carry", () => {
    const xml = sheetOf([["Value"], ["<script>&\"x\"</script>"], ["a\u0000b\u0008c\uD800d"], ["tab\tand\nnewline"]])
    assert.ok(xml.includes("&lt;script&gt;&amp;&quot;x&quot;&lt;/script&gt;"))
    assert.ok(xml.includes("a�b�c�d"))
    assert.ok(xml.includes("tab\tand\nnewline"))
  })

  it("caps a cell at the spreadsheet limit and marks the cut", () => {
    assert.equal(cellText("x".repeat(MAX_CELL_CHARS)).length, MAX_CELL_CHARS)
    const cut = cellText("x".repeat(MAX_CELL_CHARS + 500))
    assert.equal(cut.length, MAX_CELL_CHARS)
    assert.ok(cut.endsWith("…"))
  })

  it("names columns past Z and leaves an empty cell out", () => {
    const row = Array.from({ length: 28 }, (_, index) => (index === 1 ? "" : `c${index}`))
    const xml = sheetOf([row])
    assert.ok(xml.includes('<c r="AA1"') && xml.includes('<c r="AB1"'))
    assert.ok(!xml.includes('<c r="B1"'))
  })

  it("refuses a sheet name a spreadsheet would reject, and no sheets at all", () => {
    assert.throws(() => writeXlsx([]), /at least one sheet/)
    for (const name of ["", "a/b", "x".repeat(32), "what?", "[x]"]) {
      assert.throws(() => writeXlsx([{ name, rows: [] }]), /invalid or repeated sheet name/)
    }
    assert.throws(() => writeXlsx([{ name: "Data", rows: [] }, { name: "data", rows: [] }]), /invalid or repeated/)
  })

  it("gives the same bytes for the same input", () => {
    const sheets = [{ name: "Data", rows: [["a", 1]] }]
    assert.deepEqual(writeXlsx(sheets), writeXlsx(sheets))
  })
})

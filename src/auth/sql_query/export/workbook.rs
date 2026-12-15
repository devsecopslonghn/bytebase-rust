//! Single-sheet OOXML download. Every value is text, including numbers
//! outside Excel's exact range and strings that look like formulas.
use super::{ConnectError, Cursor, Value, Write, internal, unsupported};
use std::fmt::Write as _;

const TYPES: &str = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>"#;
const ROOT: &str = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
const BOOK: &str = r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
const LINKS: &str = r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>"#;

fn column(mut n: usize) -> String {
    let mut result = String::new();
    while n > 0 {
        n -= 1;
        result.insert(0, (b'A' + (n % 26) as u8) as char);
        n /= 26;
    }
    result
}

fn write_row(
    sheet: &mut String,
    index: usize,
    values: impl Iterator<Item = String>,
) -> Result<(), ConnectError> {
    write!(sheet, "<row r=\"{index}\">").map_err(internal)?;
    for (i, text) in values.enumerate() {
        if text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
        {
            return Err(unsupported());
        }
        let mut escaped = String::new();
        for (pos, ch) in text.char_indices().take(32767) {
            let bytes = &text.as_bytes()[pos..];
            match ch {
                '&' => escaped.push_str("&amp;"),
                '<' => escaped.push_str("&lt;"),
                '>' => escaped.push_str("&gt;"),
                '_' if bytes.len() >= 7
                    && bytes[1] == b'x'
                    && bytes[2..6].iter().all(u8::is_ascii_hexdigit)
                    && bytes[6] == b'_' =>
                {
                    escaped.push_str("_x005F_")
                }
                _ => escaped.push(ch),
            }
        }
        write!(
            sheet,
            r#"<c r="{}{index}" t="inlineStr"><is><t xml:space="preserve">{escaped}</t></is></c>"#,
            column(i + 1)
        )
        .map_err(internal)?;
    }
    sheet.push_str("</row>");
    Ok(())
}

pub(super) fn encode(names: &[String], rows: &[Vec<Value>]) -> Result<Vec<u8>, ConnectError> {
    let mut xml = String::from(
        r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    write_row(&mut xml, 1, names.iter().cloned())?;
    for (i, row) in rows.iter().enumerate() {
        write_row(
            &mut xml,
            i + 2,
            row.iter().map(|v| match v {
                Value::Null => String::new(),
                Value::String(s) => s.clone(),
                _ => super::scalar_text(v),
            }),
        )?;
    }
    xml.push_str("</sheetData></worksheet>");
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (path, body) in [
        ("[Content_Types].xml", TYPES),
        ("_rels/.rels", ROOT),
        ("xl/workbook.xml", BOOK),
        ("xl/_rels/workbook.xml.rels", LINKS),
        ("xl/worksheets/sheet1.xml", &xml),
    ] {
        zip.start_file(path, opts).map_err(internal)?;
        zip.write_all(body.as_bytes()).map_err(internal)?;
    }
    Ok(zip.finish().map_err(internal)?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cell_coordinates_and_formula_text() {
        assert_eq!(column(26), "Z");
        assert_eq!(column(27), "AA");
        assert_eq!(column(16384), "XFD");
        let mut row = String::new();
        write_row(
            &mut row,
            2,
            ["=1+1", " a&<b> ", "_x000A_"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert!(row.contains(">=1+1</t>") && !row.contains("<f>"));
        assert!(row.contains("> a&amp;&lt;b&gt; </t>"));
        assert!(row.contains("_x005F_x000A_"));
    }
}

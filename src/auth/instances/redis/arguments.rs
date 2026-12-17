// Byte offsets refer to the original line, even when quoted fragments
// concatenate or a hex escape decodes to a single non-UTF8 byte.
pub(in crate::auth) fn arguments(line: &str) -> Option<Vec<Vec<u8>>> {
    let mut args = Vec::new();
    let mut field = Vec::new();
    let mut started = false;
    let mut input = line.as_bytes().iter().copied().peekable();
    while let Some(b) = input.next() {
        match b {
            b' ' | b'\t' | b'\r' => {
                if started {
                    args.push(std::mem::take(&mut field));
                    if args.len() > 16 {
                        return None;
                    }
                    started = false;
                }
                continue;
            }
            b'\'' => loop {
                let next = input.next()?;
                if next == b'\'' {
                    break;
                }
                field.push(next);
            },
            b'"' => loop {
                match input.next()? {
                    b'"' => break,
                    b'\\' => field.push(match input.next()? {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        b'b' => 8,
                        b'a' => 7,
                        b'x' => {
                            let mut hex = input.clone();
                            let mut digit = || char::from(hex.next()?).to_digit(16);
                            match (digit(), digit()) {
                                (Some(a), Some(b)) => {
                                    input = hex;
                                    (16 * a + b) as u8
                                }
                                _ => b'x',
                            }
                        }
                        other => other,
                    }),
                    other => field.push(other),
                }
            },
            b'\\' => field.push(input.next()?),
            _ => field.push(b),
        }
        started = true;
    }
    if started {
        args.push(field);
    }
    Some(args)
}

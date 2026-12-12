use bytebase_rust::sharepoint::normalize_url;
use std::io::{self, BufRead};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for line in io::stdin().lock().lines() {
        let input: String = serde_json::from_str(&line?)?;
        let output = match normalize_url(&input) {
            Ok(url) => serde_json::json!({"url":url}),
            Err(error) => serde_json::json!({"error":error}),
        };
        println!("{output}");
    }
    Ok(())
}

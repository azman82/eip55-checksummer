//! Command line front end for the EIP-55 checksummer.

mod checksum;
mod keccak;

use std::process::ExitCode;

const USAGE: &str = "\
usage: checksum <address>

Applies EIP-55 mixed-case checksum casing to a 40 digit hex address.
The 0x prefix is optional and the output always carries it.

exit codes:
  0  address printed
  2  bad input, bad flag, or missing address
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<u8, String> {
    let mut address: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "checksum" if address.is_none() => {}
            other if other.starts_with('-') => return Err(format!("unknown flag {other}")),
            other => {
                if address.replace(other).is_some() {
                    return Err("expected exactly one address".to_string());
                }
            }
        }
    }

    let address = address.ok_or_else(|| "missing address".to_string())?;
    let formatted = checksum::checksum(address).map_err(|err| err.to_string())?;
    println!("{formatted}");
    Ok(0)
}

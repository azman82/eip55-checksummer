//! Command line front end for the EIP-55 checksummer.

mod checksum;
mod keccak;

use std::process::ExitCode;

const USAGE: &str = "\
usage: checksum [--verify] <address>

Applies EIP-55 mixed-case checksum casing to a 40 digit hex address.
The 0x prefix is optional and the output always carries it.

flags:
  --verify     report whether the address already carries the correct casing
  -h, --help   show this text

exit codes:
  0  address printed, or verify matched
  1  verify found a mismatch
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
    let mut verify = false;
    let mut address: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(0);
            }
            "--verify" => verify = true,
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

    if verify {
        if checksum::is_checksummed(address).map_err(|err| err.to_string())? {
            println!("ok {address}");
            return Ok(0);
        }
        let expected = checksum::checksum(address).map_err(|err| err.to_string())?;
        println!("mismatch {expected}");
        return Ok(1);
    }

    let formatted = checksum::checksum(address).map_err(|err| err.to_string())?;
    println!("{formatted}");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::run;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn help_returns_zero() {
        assert_eq!(run(&args(&["--help"])), Ok(0));
    }

    #[test]
    fn missing_address_is_an_error() {
        assert!(run(&args(&[])).is_err());
    }

    #[test]
    fn unknown_flag_is_an_error() {
        assert!(run(&args(&["--wat", "0xabc"])).is_err());
    }

    #[test]
    fn two_addresses_are_rejected() {
        assert!(run(&args(&["0xabc", "0xdef"])).is_err());
    }

    #[test]
    fn verify_reports_mismatch() {
        let flat = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359";
        assert_eq!(run(&args(&["--verify", flat])), Ok(1));
    }

    #[test]
    fn verify_accepts_checksummed_input() {
        let mixed = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359";
        assert_eq!(run(&args(&["--verify", mixed])), Ok(0));
    }
}

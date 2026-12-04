#[cfg(unix)]
mod query;
#[cfg(unix)]
mod service;
#[cfg(unix)]
mod storage;
#[cfg(unix)]
mod wire;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    match wire::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("protocol-analyzer-agent: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("protocol-analyzer-agent requires Unix domain sockets");
    std::process::ExitCode::FAILURE
}

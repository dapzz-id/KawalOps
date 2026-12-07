#[cfg(target_os = "linux")]
mod transport;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    if let Err(error) = transport::run().await {
        eprintln!("kawalops-agent: {error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("kawalops-agent requires Linux");
    std::process::ExitCode::FAILURE
}

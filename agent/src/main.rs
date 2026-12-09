#[cfg(target_os = "linux")]
mod transport;

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<(), Box<dyn std::error::Error>> = match arguments.as_slice() {
        [action, kind] if action == "--installer-template" => match kind.as_str() {
            "nginx-validate" => {
                print!("{}", include_str!("../installer/kawalops-nginx-validate.service"));
                Ok(())
            }
            "nginx-polkit" => {
                print!("{}", include_str!("../installer/kawalops-nginx-remediation.rules"));
                Ok(())
            }
            _ => Err("Unknown installer template".into()),
        },
        [action, tenant, agent] if action == "--check-local-identity" => {
            transport::check_local_identity(tenant, agent)
        }
        [action, hostname, port] if action == "--prepare-nginx-origin" => match port.parse() {
            Ok(port) => kawalops_agent::remediation::nginx_clickjacking::local::prepare_origin(
                hostname, port,
            )
            .map_err(Into::into),
            Err(error) => Err(error.into()),
        },
        _ => transport::run().await,
    };
    if let Err(error) = result {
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

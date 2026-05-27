use rmcp::{ServiceExt, transport::stdio};
mod server;
use server::ComplianceServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("[mcp-compliance] v1.0.0");
    let service = ComplianceServer::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

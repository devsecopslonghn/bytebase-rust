use std::{env, error::Error, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let address = env::var("BYTEBASE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let saas = match env::var("BYTEBASE_SAAS").as_deref() {
        Ok("true") => true,
        Ok("false") | Err(env::VarError::NotPresent) => false,
        _ => return Err("BYTEBASE_SAAS must be true or false".into()),
    };
    let listener = tokio::net::TcpListener::bind(&address).await?;
    eprintln!("Listening on {}", listener.local_addr()?);
    axum::serve(
        listener,
        bytebase_rust::router(bytebase_rust::Config { saas }),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.expect("install SIGINT handler"),
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c()
        .await
        .expect("install SIGINT handler");

    // Bound draining so an idle keep-alive connection cannot hold shutdown forever.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(10)).await;
        std::process::exit(1);
    });
}

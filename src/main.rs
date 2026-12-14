mod migrator;

use std::{env, error::Error, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let address = env::var("BYTEBASE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let saas = match env::var("BYTEBASE_SAAS").as_deref() {
        Ok("true") => true,
        Ok("false") | Err(env::VarError::NotPresent) => false,
        _ => return Err("BYTEBASE_SAAS must be true or false".into()),
    };
    let mode = match env::var("BYTEBASE_RELEASE_MODE").as_deref() {
        Ok("dev") | Err(env::VarError::NotPresent) => {
            bytebase_rust::auth::session_policy::LicenseMode::Development
        }
        Ok("prod") => bytebase_rust::auth::session_policy::LicenseMode::Production,
        _ => return Err("BYTEBASE_RELEASE_MODE must be dev or prod".into()),
    };
    let listener = tokio::net::TcpListener::bind(&address).await?;
    let mut workers = tokio::task::JoinSet::new();
    let mut heartbeat = None;
    let app = if let Ok(url) = env::var("BYTEBASE_METADATA_URL") {
        let config: tokio_postgres::Config = url.parse()?;
        if !matches!(
            config.get_ssl_mode(),
            tokio_postgres::config::SslMode::Disable
        ) {
            return Err("metadata TLS is not configured yet; this slice requires explicit sslmode=disable on disposable/local metadata".into());
        }
        let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
            config.clone(),
            tokio_postgres::NoTls,
        ))
        .max_size(4)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .wait_timeout(Some(Duration::from_secs(10)))
        .create_timeout(Some(Duration::from_secs(5)))
        .build()?;
        migrator::migrate(&pool).await?;
        let auth = bytebase_rust::auth::service::AuthService::load(pool, saas, mode)
            .await?
            .with_rollout_checks(&mut workers)
            .with_approval_checks(&mut workers);
        let (stop, shutdown_rx) = tokio::sync::oneshot::channel();
        heartbeat = Some((
            stop,
            tokio::spawn(auth.clone().send_heartbeats(shutdown_rx)),
        ));
        workers.spawn(auth.clone().run_cleaner());
        workers.spawn(auth.clone().run_database_syncs());
        workers.spawn(auth.clone().run_instance_syncs(config.clone()));
        workers.spawn(auth.clone().run_pending_tasks());
        workers.spawn(auth.clone().run_available_tasks());
        workers.spawn(auth.clone().run_postgres_tasks(config));
        workers.spawn(auth.clone().run_plan_check_worker(mode));
        workers.spawn(auth.clone().run_review_worker());
        bytebase_rust::router_with_auth(bytebase_rust::Config { saas }, auth)
    } else {
        bytebase_rust::router(bytebase_rust::Config { saas })
    };
    eprintln!("Listening on {}", listener.local_addr()?);
    let (stop, stopping) = tokio::sync::oneshot::channel::<()>();
    let serving = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stopping.await;
        }),
    );
    tokio::pin!(serving);
    let result = tokio::select! {
        result = &mut serving => {
            workers.shutdown().await;
            result
        },
        () = shutdown() => {
            // No new claims while HTTP requests drain. Join the schedulers
            // before removing the lease peers use to reap abandoned runs.
            workers.abort_all();
            let _ = stop.send(());
            let (result, ()) = tokio::join!(&mut serving, workers.shutdown());
            result
        }
    };
    // Serialize deregistration with any outstanding heartbeat update.
    if let Some((stop, task)) = heartbeat {
        let _ = stop.send(());
        task.await?;
    }
    result?;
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

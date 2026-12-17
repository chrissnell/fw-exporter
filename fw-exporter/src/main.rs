use fw_exporter::collector::{Collector, Ctor};
use fw_exporter::opts::{ArgError, Opts, USAGE};
use fw_exporter::registry::Registry;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use tiny_http::{Header, Method, Response, Server};

/// Every collector. A constructor returns `Ok(None)` when flags disable it.
const COLLECTORS: &[Ctor] = &[
    // One `module::ctor,` line each; `#[cfg(target_os = "linux")]` above Linux-only ones.
    #[cfg(target_os = "linux")]
    fw_exporter::flows::ctor,
    #[cfg(target_os = "linux")]
    fw_exporter::drops::ctor,
    #[cfg(target_os = "linux")]
    fw_exporter::ping::ctor,
];

fn main() -> ExitCode {
    let o = match Opts::parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(ArgError::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(ArgError::Invalid(e)) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    if let Some(dir) = &o.record {
        return match fw_exporter::record::run(dir, o.interval, o.rcvbuf) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("record: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let mut collectors = Vec::with_capacity(COLLECTORS.len());
    for ctor in COLLECTORS {
        match ctor(&o) {
            Ok(Some(c)) => collectors.push(c),
            Ok(None) => {}
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }
    let reg = Arc::new(Registry::default());

    if o.once {
        for c in &mut collectors {
            c.tick(&reg);
        }
        print!("{}", reg.render());
        return if reg.healthy() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let server = match Server::http(o.listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("bind {}: {e}", o.listen);
            return ExitCode::FAILURE;
        }
    };

    // A dead collector thread would leave its last metrics reported as up
    // forever. Exit instead and let the service manager restart us.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(70);
    }));

    for c in collectors {
        spawn(c, &reg, &o);
    }
    eprintln!("listening on http://{}/metrics", o.listen);
    serve(&server, &reg);
    eprintln!("http server stopped");
    ExitCode::FAILURE
}

fn spawn(c: Box<dyn Collector>, reg: &Arc<Registry>, o: &Opts) {
    let reg = Arc::clone(reg);
    let period = o.interval;
    thread::Builder::new()
        .name(c.name().into())
        .spawn(move || c.run(&reg, period))
        .expect("spawn collector thread");
}

fn serve(server: &Server, reg: &Registry) {
    let content_type = Header::from_bytes(
        &b"Content-Type"[..],
        &b"text/plain; version=0.0.4; charset=utf-8"[..],
    )
    .expect("static header");
    for req in server.incoming_requests() {
        let path = req.url().split('?').next().unwrap_or_default();
        let resp = match (req.method(), path) {
            (Method::Get, "/metrics") => {
                Response::from_string(reg.render()).with_header(content_type.clone())
            }
            (_, "/metrics") => Response::from_string("method not allowed\n").with_status_code(405),
            _ => Response::from_string("not found\n").with_status_code(404),
        };
        if let Err(e) = req.respond(resp) {
            eprintln!("http: {e}");
        }
    }
}

use actix_web::{get, web, App, HttpResponse, HttpServer};
use std::process::Command;
use std::fs;

#[get("/run/{cmd}")]
async fn run(path: web::Path<String>) -> HttpResponse {
    let cmd = path.into_inner();
    let out = Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
    HttpResponse::Ok().body(String::from_utf8_lossy(&out.stdout).to_string())
}

#[get("/read")]
async fn read(q: web::Query<std::collections::HashMap<String, String>>) -> HttpResponse {
    let name = q.get("f").cloned().unwrap_or_default();
    let data = fs::read_to_string(format!("/srv/{}", name)).unwrap_or_default();
    HttpResponse::Ok().body(data)
}

fn checksum(data: &[u8]) -> u32 {
    let mut sum: u32 = 0;
    for b in data {
        sum = sum.wrapping_add(*b as u32);
    }
    unsafe { std::ptr::read_volatile(&sum) }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    println!("{}", checksum(b"abc"));
    HttpServer::new(|| App::new().service(run).service(read)).bind(("0.0.0.0", 8080))?.run().await
}

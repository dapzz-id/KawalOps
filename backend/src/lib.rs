//! KawalOps Backend Modular Monolith — Laravel-Style Directory Architecture
//!
//! Modules follow the locked repository structure in `AGENTS.md`:
//! - `bootstrap`: Application state, SQLx PostgreSQL pool, R2 client, router & background job runner
//! - `config`: Validated environment configurations (`app`, `database`, `storage_r2`, `belibayar`, `ai`)
//! - `routes`: HTTP routing definitions (`api`, `agent_ingest`, `webhooks`)
//! - `app`: Domain controllers, middleware, request DTOs, JSON resources, models, services, and jobs

pub mod app;
pub mod bootstrap;
pub mod config;
pub mod routes;

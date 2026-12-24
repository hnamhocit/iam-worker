create table if not exists public.app_remote_config_versions (
  id bigint generated always as identity primary key,
  app_id text not null references public.apps(id) on delete cascade,
  environment text not null check (environment in ('development', 'staging', 'production')),
  config jsonb not null default '{}'::jsonb,
  is_enabled boolean not null default false,
  actor_id text,
  created_at timestamptz not null default now()
);

create index if not exists app_remote_config_versions_lookup_idx
  on public.app_remote_config_versions (app_id, environment, id desc);

insert into public.app_remote_config_versions (app_id, environment, config, is_enabled, created_at)
select app_id, 'production', config, is_enabled, coalesce(updated_at, now())
from public.app_remote_configs
where not exists (
  select 1
  from public.app_remote_config_versions version
  where version.app_id = app_remote_configs.app_id
    and version.environment = 'production'
);

revoke all on public.app_remote_config_versions from anon, authenticated;
grant select, insert on public.app_remote_config_versions to service_role;
grant usage, select on sequence public.app_remote_config_versions_id_seq to service_role;

# Changelog

## 2.1.0

### Fixed

- **Link fault alerts might never fire.** Live readings in the `nvmon_link_fault_info` labels created a new series
  every cycle, which kept resetting the alert timer. The `summary` label is now `action`, and the alerts use
  `nvmon_link_status`.
- **Jira comment spam.** Unchanged faults got repeated "findings changed" comments because health checks were left out
  between check cycles.
- **Least-privilege sudo didn't work.** Commands ran through `sudo sh -c`, so the documented sudoers entry never matched.
  Each program now runs directly. If you override a `sudo:` command, use one program per entry with no pipes.
- **Receive-error alert missed some ports.** It needed both CRC and symbol counters, which many port types don't report.

### Changed

- Unknown SSH hosts are now rejected by default. Set `ssh.host_key_policy` to `warn` for the old behavior.

## 2.0.0

- First packaged version: health checks, port telemetry, link fault isolation, Prometheus, and Jira.

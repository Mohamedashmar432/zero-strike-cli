# Config-Switching Feature — Design Spec

**Date:** 2026-06-16  
**Status:** Approved

---

## Problem

Zero-Strike stores multiple LLM providers and Azure DevOps org/project configs in its local SQLite database. There is no way to change which one is the active (default) entry after it has been saved — the user must delete and re-add an entry to change the default. This is especially painful when switching between client Azure organisations or rotating LLM providers.

---

## Goal

Allow users to switch the active (default) config entry for LLM providers and Azure DevOps configs with a single CLI command or interactively from `config show`.

---

## Scope

- New CLI subcommands: `zero-strike config use-llm`, `zero-strike config use-azure`
- Updated `config show`: interactive switch prompt after displaying tables
- Updated `config_menu` help text
- Two new ConfigService methods + move `delete_source_control` into the service
- Unit tests for all new ConfigService methods

Out of scope: per-scan config override flags, profiles/workspaces, GitHub/GitLab sources.

---

## Architecture

Two layers are touched; no schema changes are required.

### Layer 1 — ConfigService (`src/services/config_service.py`)

Three new methods:

```
set_default_llm_provider(provider_id: int) -> bool
  1. Unset is_default on all LLMProvider rows.
  2. Set is_default=True on the row with provider_id.
  3. Return False if the id does not exist (no commit).

set_default_source_control(config_id: int) -> bool
  1. Look up the row to get its platform value.
  2. Unset is_default on all SourceControlConfig rows for that platform.
  3. Set is_default=True on config_id row.
  4. Return False if the id does not exist (no commit).

delete_source_control(config_id: int) -> bool
  Extracted from the inline raw-session block in config_remove_azure.
  Mirrors delete_llm_provider for consistency.
```

### Layer 2 — CLI (`src/main.py`)

**Shared helper functions (private, not Typer commands):**

```
_pick_default_llm(svc: ConfigService) -> None
  - Load all LLM providers.
  - Display numbered list; mark current default with (current default).
  - Prompt for selection (Enter = cancel).
  - Call svc.set_default_llm_provider(id) and print confirmation.

_pick_default_azure(svc: ConfigService) -> None
  - Same pattern for SourceControlConfig.
```

**New commands:**

```
@config_app.command("use-llm")
  Calls _pick_default_llm(ConfigService()).

@config_app.command("use-azure")
  Calls _pick_default_azure(ConfigService()).
```

**Updated `config show`:**
After displaying all tables + NVD key, add an interactive prompt:

```
Switch default?  [l] LLM provider   [a] Azure config   [Enter] done:
```

- `l` → call `_pick_default_llm` inline
- `a` → call `_pick_default_azure` inline
- Enter / any other key → exit silently

Tables are not re-printed after switching; user can re-run `config show` to verify.

**Updated `config_menu`:**
Two additional lines in the printed help:

```
  switch     → zero-strike config use-llm      Switch default LLM provider
  switch     → zero-strike config use-azure    Switch default Azure org/project
```

---

## UX Example

```
$ zero-strike config use-llm

Saved LLM Providers

  1. anthropic / claude-sonnet-4-6          (current default)
  2. openai / gpt-4o
  3. lmstudio / openai/llama-3.2 @ http://localhost:1234/v1

Select new default [Enter to cancel]: 2

Default LLM provider switched to: openai / gpt-4o
```

```
$ zero-strike config show

[... existing tables ...]

Switch default?  [l] LLM provider   [a] Azure config   [Enter] done: a

Saved Azure DevOps Configs

  1. mycompany / projectA      (current default)
  2. clientcorp / backend

Select new default [Enter to cancel]: 2

Default Azure config switched to: clientcorp / backend
```

---

## Tests (`tests/unit/test_config_service.py`)

| Test | Assertion |
|------|-----------|
| `test_set_default_llm_provider_clears_others` | bulk UPDATE called, then targeted UPDATE |
| `test_set_default_llm_provider_returns_false_for_missing_id` | returns False, no commit |
| `test_set_default_source_control_clears_others` | unsets platform-scoped rows, sets target |
| `test_delete_source_control` | mirrors `test_delete_llm_provider` pattern |

All tests follow the existing `_make_session_mock(mocker)` helper convention.

---

## File Changelist

| File | Change |
|------|--------|
| `src/services/config_service.py` | Add `set_default_llm_provider`, `set_default_source_control`, `delete_source_control` |
| `src/main.py` | Add `_pick_default_llm`, `_pick_default_azure` helpers; add `use-llm`, `use-azure` commands; update `config show` and `config_menu` |
| `tests/unit/test_config_service.py` | Add 4 new tests |

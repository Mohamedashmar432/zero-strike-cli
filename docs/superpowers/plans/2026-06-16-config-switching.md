# Config-Switching Feature Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let users switch which LLM provider and Azure DevOps config is active via `zero-strike config use-llm` / `use-azure`, and from within `config show`.

**Architecture:** Add three methods to `ConfigService` (set_default_llm_provider, set_default_source_control, delete_source_control), two private CLI helper functions (_pick_default_llm, _pick_default_azure), two new Typer subcommands, and an interactive prompt at the end of `config show`. All wiring is in the two existing files — no new files, no schema changes.

**Tech Stack:** Python, Typer, Rich (Prompt/Console), SQLAlchemy, pytest-mock

---

### Task 1: Add `set_default_llm_provider` to ConfigService

**Files:**
- Modify: `src/services/config_service.py` (after `delete_llm_provider`, ~line 93)
- Test: `tests/unit/test_config_service.py`

- [ ] **Step 1: Write two failing tests**

Open `tests/unit/test_config_service.py` and append at the end:

```python
def test_set_default_llm_provider_clears_others(mocker):
    provider = LLMProvider()
    provider.id = 2
    provider.is_default = False
    session = _make_session_mock(mocker, return_value=provider)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_llm_provider(2)
    assert result is True
    assert provider.is_default is True
    session.query.return_value.update.assert_called_once_with({"is_default": False})
    session.commit.assert_called_once()


def test_set_default_llm_provider_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_llm_provider(999)
    assert result is False
```

- [ ] **Step 2: Run tests to verify they fail**

```
cd C:\Users\MohamedAshmar\playground\zero-strike-cli
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_set_default_llm_provider_clears_others tests/unit/test_config_service.py::test_set_default_llm_provider_returns_false_for_missing_id -v
```

Expected: FAIL — `AttributeError: 'ConfigService' object has no attribute 'set_default_llm_provider'`

- [ ] **Step 3: Implement the method**

In `src/services/config_service.py`, add after `delete_llm_provider` (after line 93):

```python
    def set_default_llm_provider(self, provider_id: int) -> bool:
        session = _session()
        try:
            row = session.query(LLMProvider).filter_by(id=provider_id).first()
            if not row:
                return False
            session.query(LLMProvider).update({"is_default": False})
            row.is_default = True
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
```

- [ ] **Step 4: Run tests to verify they pass**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_set_default_llm_provider_clears_others tests/unit/test_config_service.py::test_set_default_llm_provider_returns_false_for_missing_id -v
```

Expected: PASSED (both)

- [ ] **Step 5: Commit**

```
git add src/services/config_service.py tests/unit/test_config_service.py
git commit -m "feat: add set_default_llm_provider to ConfigService"
```

---

### Task 2: Add `set_default_source_control` to ConfigService

**Files:**
- Modify: `src/services/config_service.py` (after `set_default_llm_provider`)
- Test: `tests/unit/test_config_service.py`

- [ ] **Step 1: Write two failing tests**

Append to `tests/unit/test_config_service.py`:

```python
def test_set_default_source_control_clears_others(mocker):
    sc = SourceControlConfig()
    sc.id = 3
    sc.platform = "azure-devops"
    sc.is_default = False
    session = _make_session_mock(mocker, return_value=sc)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_source_control(3)
    assert result is True
    assert sc.is_default is True
    session.query.return_value.filter_by.return_value.update.assert_called_once_with({"is_default": False})
    session.commit.assert_called_once()


def test_set_default_source_control_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().set_default_source_control(999)
    assert result is False
```

- [ ] **Step 2: Run tests to verify they fail**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_set_default_source_control_clears_others tests/unit/test_config_service.py::test_set_default_source_control_returns_false_for_missing_id -v
```

Expected: FAIL — `AttributeError: 'ConfigService' object has no attribute 'set_default_source_control'`

- [ ] **Step 3: Implement the method**

In `src/services/config_service.py`, add after `set_default_llm_provider`:

```python
    def set_default_source_control(self, config_id: int) -> bool:
        session = _session()
        try:
            row = session.query(SourceControlConfig).filter_by(id=config_id).first()
            if not row:
                return False
            session.query(SourceControlConfig).filter_by(platform=row.platform).update({"is_default": False})
            row.is_default = True
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
```

- [ ] **Step 4: Run tests to verify they pass**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_set_default_source_control_clears_others tests/unit/test_config_service.py::test_set_default_source_control_returns_false_for_missing_id -v
```

Expected: PASSED (both)

- [ ] **Step 5: Commit**

```
git add src/services/config_service.py tests/unit/test_config_service.py
git commit -m "feat: add set_default_source_control to ConfigService"
```

---

### Task 3: Add `delete_source_control` to ConfigService and refactor `config_remove_azure`

**Files:**
- Modify: `src/services/config_service.py` (after `set_default_source_control`)
- Modify: `src/main.py` — `config_remove_azure` tail (lines 611–629)
- Test: `tests/unit/test_config_service.py`

- [ ] **Step 1: Write a failing test**

Append to `tests/unit/test_config_service.py`:

```python
def test_delete_source_control(mocker):
    sc = SourceControlConfig()
    sc.id = 1
    session = _make_session_mock(mocker, return_value=sc)
    from src.services.config_service import ConfigService
    result = ConfigService().delete_source_control(1)
    assert result is True
    session.delete.assert_called_once_with(sc)
    session.commit.assert_called_once()


def test_delete_source_control_returns_false_for_missing_id(mocker):
    _make_session_mock(mocker, return_value=None)
    from src.services.config_service import ConfigService
    result = ConfigService().delete_source_control(999)
    assert result is False
```

- [ ] **Step 2: Run tests to verify they fail**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_delete_source_control tests/unit/test_config_service.py::test_delete_source_control_returns_false_for_missing_id -v
```

Expected: FAIL — `AttributeError: 'ConfigService' object has no attribute 'delete_source_control'`

- [ ] **Step 3: Implement the method**

In `src/services/config_service.py`, add after `set_default_source_control`:

```python
    def delete_source_control(self, config_id: int) -> bool:
        session = _session()
        try:
            row = session.query(SourceControlConfig).filter_by(id=config_id).first()
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
```

- [ ] **Step 4: Run tests to verify they pass**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py::test_delete_source_control tests/unit/test_config_service.py::test_delete_source_control_returns_false_for_missing_id -v
```

Expected: PASSED (both)

- [ ] **Step 5: Refactor `config_remove_azure` in `src/main.py`**

Find the tail of `config_remove_azure` (currently lines ~611–629) — replace the inline raw-session block with a call to the new service method.

Replace this block:

```python
    # Reuse delete via raw session since we only have delete_llm_provider for LLM
    # Add delete_source_control to ConfigService
    from src.database.connection import get_session_factory, init_db
    from src.database.models import SourceControlConfig as SCModel
    init_db()
    session = get_session_factory()()
    try:
        row = session.query(SCModel).filter_by(id=target.id).first()
        if row:
            session.delete(row)
            session.commit()
            console.print("[green]Deleted.[/green]")
        else:
            console.print("[red]Entry not found.[/red]")
    except Exception as exc:
        session.rollback()
        console.print(f"[red]Error: {exc}[/red]")
    finally:
        session.close()
```

With:

```python
    if svc.delete_source_control(target.id):
        console.print("[green]Deleted.[/green]")
    else:
        console.print("[red]Entry not found.[/red]")
```

- [ ] **Step 6: Run full config service test suite to confirm nothing broke**

```
.venv\Scripts\python -m pytest tests/unit/test_config_service.py -v
```

Expected: All tests PASSED

- [ ] **Step 7: Commit**

```
git add src/services/config_service.py src/main.py tests/unit/test_config_service.py
git commit -m "feat: add delete_source_control to ConfigService, refactor config_remove_azure"
```

---

### Task 4: Add `_pick_default_llm`, `_pick_default_azure` helpers and `use-llm` / `use-azure` commands

**Files:**
- Modify: `src/main.py` — add helpers before `config_show`, add two new commands after `config_remove_azure`, update `config_menu`

- [ ] **Step 1: Add private helper functions before `config_show`**

In `src/main.py`, insert the following two functions immediately before the `@config_app.command("show")` line (currently around line 424):

```python
def _pick_default_llm(svc: "ConfigService") -> None:
    providers = svc.list_llm_providers()
    if not providers:
        console.print("[yellow]No LLM providers configured.[/yellow]")
        return

    console.print("\n[bold]Saved LLM Providers[/bold]\n")
    for i, p in enumerate(providers, 1):
        base = svc.get_llm_base_url(p)
        suffix = f" @ {base}" if base else ""
        tag = " [green](current default)[/green]" if p.is_default else ""
        console.print(f"  {i}. {p.provider_name} / {p.model_name}{suffix}{tag}")

    choice = Prompt.ask("\nSelect new default [Enter to cancel]", default="").strip()
    if not choice:
        console.print("Cancelled.")
        return

    try:
        target = providers[int(choice) - 1]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    svc.set_default_llm_provider(target.id)
    console.print(f"[green]Default LLM provider switched to: {target.provider_name} / {target.model_name}[/green]")


def _pick_default_azure(svc: "ConfigService") -> None:
    configs = svc.list_source_controls()
    if not configs:
        console.print("[yellow]No Azure DevOps configs saved.[/yellow]")
        return

    console.print("\n[bold]Saved Azure DevOps Configs[/bold]\n")
    for i, sc in enumerate(configs, 1):
        tag = " [green](current default)[/green]" if sc.is_default else ""
        console.print(f"  {i}. {sc.platform} / {sc.organization} / {sc.project}{tag}")

    choice = Prompt.ask("\nSelect new default [Enter to cancel]", default="").strip()
    if not choice:
        console.print("Cancelled.")
        return

    try:
        target = configs[int(choice) - 1]
    except (ValueError, IndexError):
        console.print("[red]Invalid selection.[/red]")
        return

    svc.set_default_source_control(target.id)
    console.print(f"[green]Default Azure config switched to: {target.organization} / {target.project}[/green]")
```

Note: `ConfigService` is referenced as a string type hint here (forward reference); the actual import happens inside each Typer command function as the existing commands do.

- [ ] **Step 2: Add `use-llm` and `use-azure` commands after `config_remove_azure`**

At the end of the `# ─── CONFIG ───` section in `src/main.py` (after `config_remove_azure`, currently around line 629), add:

```python
@config_app.command("use-llm")
def config_use_llm() -> None:
    """Switch the default LLM provider."""
    from src.services.config_service import ConfigService
    _pick_default_llm(ConfigService())


@config_app.command("use-azure")
def config_use_azure() -> None:
    """Switch the default Azure DevOps config."""
    from src.services.config_service import ConfigService
    _pick_default_azure(ConfigService())
```

- [ ] **Step 3: Update `config_menu` to show the new commands**

Find the `config_menu` function (around line 239). Add two lines after the existing `remove` lines:

```python
    console.print("  switch     → [dim]zero-strike config use-llm[/dim]       Switch default LLM provider")
    console.print("  switch     → [dim]zero-strike config use-azure[/dim]     Switch default Azure org/project")
```

The full `config_menu` body should now read:

```python
    console.print("\n[bold]Zero-Strike Configuration[/bold]\n")
    console.print("  configure  → [dim]zero-strike config llm[/dim]         Add LLM provider")
    console.print("  configure  → [dim]zero-strike config azure[/dim]       Add Azure DevOps")
    console.print("  configure  → [dim]zero-strike config nvd[/dim]         Configure NVD API key")
    console.print("  view       → [dim]zero-strike config show[/dim]        View all config")
    console.print("  test       → [dim]zero-strike config test[/dim]        Test connections")
    console.print("  switch     → [dim]zero-strike config use-llm[/dim]       Switch default LLM provider")
    console.print("  switch     → [dim]zero-strike config use-azure[/dim]     Switch default Azure org/project")
    console.print("  remove     → [dim]zero-strike config remove-llm[/dim]   Remove an LLM entry")
    console.print("  remove     → [dim]zero-strike config remove-azure[/dim]  Remove an Azure entry")
    console.print()
```

- [ ] **Step 4: Smoke-test the CLI help to verify commands registered**

```
.venv\Scripts\python -m src.main config --help
```

Expected output includes:
```
  use-llm    Switch the default LLM provider.
  use-azure  Switch the default Azure DevOps config.
```

- [ ] **Step 5: Commit**

```
git add src/main.py
git commit -m "feat: add use-llm and use-azure config switch commands"
```

---

### Task 5: Update `config show` with interactive switch prompt

**Files:**
- Modify: `src/main.py` — `config_show` function (currently ends around line 474)

- [ ] **Step 1: Add the switch prompt at the end of `config_show`**

In `src/main.py`, find the `config_show` function. It currently ends after printing the NVD key section. Add the following block at the very end of the function body (after the NVD `else` branch):

```python
    # Interactive switch prompt
    console.print()
    action = Prompt.ask(
        "[dim]Switch default?  [l] LLM provider   [a] Azure config   [Enter] done[/dim]",
        default="",
    ).strip().lower()
    if action == "l":
        _pick_default_llm(svc)
    elif action == "a":
        _pick_default_azure(svc)
```

The complete end of `config_show` after the NVD block should look like:

```python
    # NVD Configuration
    nvd_key = svc.get_nvd_api_key()
    if nvd_key:
        masked_nvd = f"{'*' * (len(nvd_key) - 4)}{nvd_key[-4:]}" if len(nvd_key) > 4 else "****"
        console.print(f"\n[bold]NVD API Key:[/bold] {masked_nvd} [green](configured)[/green]")
    else:
        console.print("\n[bold]NVD API Key:[/bold] [yellow]not configured (anonymous rate limit: 5 req/30s)[/yellow]")

    # Interactive switch prompt
    console.print()
    action = Prompt.ask(
        "[dim]Switch default?  [l] LLM provider   [a] Azure config   [Enter] done[/dim]",
        default="",
    ).strip().lower()
    if action == "l":
        _pick_default_llm(svc)
    elif action == "a":
        _pick_default_azure(svc)
```

- [ ] **Step 2: Run the full unit test suite to confirm nothing broke**

```
.venv\Scripts\python -m pytest tests/unit/ -v
```

Expected: All tests PASSED (no regressions)

- [ ] **Step 3: Commit**

```
git add src/main.py
git commit -m "feat: add interactive switch prompt to config show"
```

---

### Task 6: Run full test suite and verify

- [ ] **Step 1: Run all tests**

```
.venv\Scripts\python -m pytest tests/ -v
```

Expected: All tests PASSED

- [ ] **Step 2: Verify `config --help` shows all commands**

```
.venv\Scripts\python -m src.main config --help
```

Expected output (abridged):
```
Commands:
  azure       Configure Azure DevOps credentials.
  llm         Configure an LLM provider (API key, model, base URL).
  nvd         Configure NVD API key.
  remove-azure  Remove a saved Azure DevOps configuration entry.
  remove-llm  Remove a saved LLM provider entry.
  show        Display current configuration (secrets masked).
  test        Test all saved connections.
  use-azure   Switch the default Azure DevOps config.
  use-llm     Switch the default LLM provider.
```

- [ ] **Step 3: Verify no broken imports**

```
.venv\Scripts\python -c "from src.main import app; print('OK')"
```

Expected: `OK`

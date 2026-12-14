# Settings screen design

[Documentation](README.md) · [Policy reference](DEPLOYMENT.md)

## One screen, one owner

Settings is a `DLG_SETTINGS` child dialog inside the vault window, addressed
through `g_settings_hwnd`. Showing or hiding that window replaces the old
approach of toggling separate arrays of controls owned by `DLG_VAULT`.

```mermaid
flowchart TD
    A["Vault window"] --> B["Vault controls"]
    A --> C["Settings child dialog"]
    C --> D["Settings controls"]
    E["Settings row table"] --> F["Populate and apply policy locks"]
    E --> G["Read, clamp, and persist preferences"]
    F --> D
    D --> G
```

A settings control must be addressed through its owning dialog. Win32 calls can
fail silently when given the parent window instead: text writes disappear,
numeric reads return zero, and a missing control can yield a null handle.
Passing that null handle to `InvalidateRect` can repaint unrelated windows.

The earlier overlay used duplicated state (`g_menu_open` and `g_overlay`),
control-ID arrays, and painter-specific visibility rules. The child-dialog
refactor removed that duplication. `g_menu_open` still tracks settings state.

## Sidebar navigation

Settings opens on **TPM & Hello**. The five sidebar buttons select pages inside
the same child dialog. The footer, divider and sidebar stay visible. Each
`IDC_V_PAGE_*` heading in `vordr.rc` starts a group of controls that shares its
content area with the other pages. `tools/rccheck.py` checks the geometry of
each group against itself and the shared controls.

`gui_settings_page` uses the five zero-terminated lists in `settings_pages`
to show just the selected group. Switching pages preserves the existing controls
and unsaved edits. The ordinary paint path and animated compositor share
`gui_settings_draw` for descriptions, dividers and the shortcut warning.
The Guardian shader uses a separate cache key while Settings is open.

## Table-driven settings

`g_setrows` in `src/gui.asm` describes the controls mapped to DWORD settings:
control ID, kind, value global, registry name, policy-lock flag, clamp, and flags.

- `gui_settings_populate` initializes controls and applies HKLM policy locks.
- `gui_settings_store` reads, clamps, and persists unlocked rows when the user closes
  or saves Settings normally; locking the vault (`vp_lock`) discards unsaved Settings
  edits rather than auto-committing them.
- Each row has its own handling, so one locked or invalid value does not skip
  unrelated settings.
- TPM enrollment and mode switches (`Off`, `TPM only`, `TPM + PIN`, `TPM + Hello`)
  remain explicit: wrapping, rotating, or deleting PCP/Hello keys is a side effect,
  not just writing a preference.
- Color scheme (`IDC_V_MTHEME`, 9 palettes + Follow Windows) and backdrop
  (`IDC_V_MBKD`, 16 GPU procedural styles + Flat) use compact single-button cycling
  selectors rendered through the unified off-screen compositor (`gui_present_composite`).

The idle timer is re-armed after settings are stored. A changed timeout must
take effect without requiring another unlock.

## Painting and layout

The child owns its coordinate space and can be resized as one window. That
does not eliminate all parent-painting concerns. The vault window does not
use `WS_CLIPCHILDREN`; its background erase can paint beneath the child during
resize. The field-card painting guard therefore remains.

Do not remove that guard merely because Settings has a separate HWND. Adding
`WS_CLIPCHILDREN` would affect every child and needs its own visual review.

Runtime-populated captions should start empty in the resource template.
A convincing placeholder can hide a failed write to the wrong dialog.

## Adding or changing a setting

1. Add the resource control under its page heading in `DLG_SETTINGS` with a unique ID.
   Include it in the corresponding list in `settings_pages` and test its visibility.
2. Add the matching assembly constant and, where applicable, a `g_setrows` row.
3. Define the default, clamp, registry type, and HKLM lock behavior.
4. Keep actions such as TPM enrollment outside generic persistence loops.
5. Update the [deployment table](DEPLOYMENT.md#properties) and MSI property
   mapping if administrators should be able to install that policy.
6. Run `idcheck`, `dlgtarget`, `rccheck`, and a strict build.
7. Test populate/save, zero and out-of-range values, independent locked rows,
   resize, close, and locking while Settings is open.

## What the checks do not cover

`tools/dlgtarget.py` checks known window targets and settings-table ownership.
It does not fully infer arbitrary local HWND expressions. Moving IDs into a
table once reduced its call coverage sharply; explicit table checks were needed
to restore useful coverage.

A clean static check or geometry probe does not establish correct colors,
readable captions, focus, or flicker-free repainting. Those still need on-screen
verification.

# Troubleshooting

Start with `flutter_guard doctor`. It shows what the audit can and cannot see.

## Command not found

The pub cache is not on your `PATH`. This always works:

```sh
dart pub global run flutter_production_guard:flutter_guard audit
```

To fix it for good on Windows PowerShell, then open a new terminal:

```powershell
$bin = "$env:LOCALAPPDATA\Pub\Cache\bin"
$old = [Environment]::GetEnvironmentVariable("Path", "User")
[Environment]::SetEnvironmentVariable("Path", "$old;$bin", "User")
```

On macOS and Linux add `export PATH="$PATH:$HOME/.pub-cache/bin"` to `~/.zshrc` or `~/.bashrc`.

## Plugin checks are skipped

Run `flutter pub get` on this machine. The file it writes contains absolute paths, so a copy from another computer does not help.

## No pubspec.yaml found

You are probably at the root of a monorepo. The message lists the projects below it. Pass one with `--path`.

## pub.dev could not be reached

The audit uses the usual `HTTPS_PROXY` and `NO_PROXY` variables. Without a connection, use `--offline`. Online checks are then listed as skipped.

## Exit code 2

A check could not read a file, often a binary property list or a broken JSON file. The output names the check. Fix the file, or switch the rule off with a comment that says why.

## Odd characters or no colours

The tool uses plain ASCII in old Windows consoles. Windows Terminal shows the full output. `NO_COLOR=1` or `--no-color` turns colours off, `--color` forces them.

## A finding is wrong

`flutter_guard rules explain THE-ID` lists the known false positives. [Accept it with a reason](configuration.md#accept-a-finding), and please [tell us](https://github.com/shirazahmed93-png/flutter-production-guard/issues/new/choose).

## Internal error

Run again with the environment variable `FLUTTER_GUARD_DEBUG=1` and add the output to an issue. Check it for private details first.

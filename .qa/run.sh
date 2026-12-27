#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

AST_GREP_VERSION="${AST_GREP_VERSION:-0.51.4}"
SHELLCHECK_SEVERITY="${SHELLCHECK_SEVERITY:-warning}"

usage() {
  cat <<'EOF'
Usage: .qa/run.sh [all|rules|scan|shellcheck]

  all         Run ast-grep rule self-tests, ast-grep scan, and ShellCheck.
  rules       Run ast-grep rule self-tests only.
  scan        Run the ast-grep rules against the repository.
  shellcheck  Run ShellCheck against tracked shell scripts.

Environment:
  AST_GREP_VERSION       @ast-grep/cli version to use through npx (default: 0.51.4)
  SHELLCHECK_SEVERITY    ShellCheck severity (default: warning)
EOF
}

ast_grep() {
  if command -v ast-grep >/dev/null 2>&1; then
    ast-grep "$@"
  elif command -v npx >/dev/null 2>&1; then
    npx --yes --package "@ast-grep/cli@${AST_GREP_VERSION}" ast-grep "$@"
  else
    echo "ast-grep is not installed; install @ast-grep/cli@${AST_GREP_VERSION} or Node.js." >&2
    return 1
  fi
}

run_rules() {
  ast_grep test --config .qa/sgconfig.yml
}

run_scan() {
  ast_grep scan --config .qa/sgconfig.yml .
}

run_shellcheck() {
  local -a files=()
  local file

  while IFS= read -r file; do
    case "$file" in
      */testdata/*|*/node_modules/*|*/dist/*) continue ;;
    esac
    files+=("$file")
  done < <(git ls-files --cached --others --exclude-standard '*.sh')

  if [ "${#files[@]}" -eq 0 ]; then
    echo "No tracked shell scripts found."
    return 0
  fi

  if ! command -v shellcheck >/dev/null 2>&1; then
    echo "shellcheck is not installed; install ShellCheck v0.12.0 or newer." >&2
    return 1
  fi

  shellcheck --severity="$SHELLCHECK_SEVERITY" --format=gcc "${files[@]}"
}

case "${1:-all}" in
  all)
    run_rules
    run_scan
    run_shellcheck
    ;;
  rules)
    run_rules
    ;;
  scan)
    run_scan
    ;;
  shellcheck)
    run_shellcheck
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

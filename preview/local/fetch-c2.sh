#!/usr/bin/env bash
# Copies the content plugin and its public synthetic examples of an exact commit into c2/ (not in git), read by mu-plugin.php.
# The stand then shows a C2 article through the plugin's own renderer. Run in a checkout: bash preview/local/fetch-c2.sh
set -euo pipefail
cd "$(dirname "$0")"
COMMIT=ccbcc36
rm -rf c2 && mkdir c2
git -C ../.. -c core.autocrlf=false archive "$COMMIT" wp-content/plugins/cyberdat-content schemas/content-agent-c2/v2.4/example.story.json schemas/content-agent-c2/v2.5/example.group.json | tar -x -C c2
echo "c2/ from $COMMIT"

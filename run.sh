#!/usr/bin/env bash
# Starts GUARDIAN, then open http://localhost:8501 in a browser (it usually opens by itself).
cd "$(dirname "$0")" || exit 1
if [ ! -x venv/bin/streamlit ]; then
  echo "GUARDIAN is not installed yet. Run:  ./install.sh"
  exit 1
fi
exec venv/bin/streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false

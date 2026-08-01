# Apate

A debug tool for polluting the abuse databases with your own private IP.

## Setup

Requires Python 3.10+.

```bash
git clone git@github.com:GoofyGoofsterClub/apate.git
cd apate

# Create and activate a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate

# Install in editable mode
pip install -e .

# Copy and edit the config
cp config.example.toml config.toml
```

Set your AbuseIPDB key (optional but needed for reputation checks):

```bash
export APATE_ABUSEIPDB_KEY="your_key_here"
```

## Usage

```bash
# Check current IP reputation (one-shot)
apate check

# Run the inflate phase only (aggressor + WAF trigger + port knocker)
apate inflate -d 3600

# Run the monitor only (captcha/block detection)
apate monitor

# Run everything: inflate + monitor, then generate a report
apate run -d 3600

# Print a report from a previous run's log
apate report -l apate.log
```

All commands accept `--config/-c` to point at a non-default config file.

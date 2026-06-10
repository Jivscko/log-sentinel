# 📊 log-sentinel

A lightweight CLI log analyzer that parses log files and generates summary reports with error rates, pattern detection, and timeline analysis. Works with common log formats out of the box.

## Features

- **Multi-format support**: Detects and parses common log formats (syslog, Apache, Nginx, JSON, and plain text)
- **Error rate analysis**: Calculates error-to-total ratios and flags anomalous periods
- **Pattern detection**: Identifies repeated error messages and groups them by frequency
- **Timeline breakdown**: Hourly/daily breakdown of log activity with error heatmaps
- **Top-N reporting**: Shows the most frequent log messages, IPs, and error patterns
- **Filtering**: Filter by severity level, time range, regex pattern, or IP address
- **Export**: Output reports as plain text, JSON, or Markdown

## Installation

```bash
pip install log-sentinel
```

Or clone and run directly:

```bash
git clone https://github.com/Jivscko/log-sentinel.git
cd log-sentinel
pip install .
```

## Usage

### Basic Analysis

```bash
# Analyze a single log file
python log_sentinel.py /var/log/syslog

# Analyze multiple files
python log_sentinel.py /var/log/*.log

# Pipe from stdin
cat app.log | python log_sentinel.py -
```

### Filtering

```bash
# Show only errors and above
python log_sentinel.py app.log --level ERROR

# Filter by time range
python log_sentinel.py app.log --from "2025-01-01" --to "2025-01-31"

# Filter by regex pattern
python log_sentinel.py app.log --pattern "timeout|connection refused"

# Filter by IP
python log_sentinel.py access.log --ip 192.168.1.100
```

### Output Formats

```bash
# JSON output
python log_sentinel.py app.log --format json

# Markdown report
python log_sentinel.py app.log --format markdown --output report.md

# Top 20 entries
python log_sentinel.py app.log --top 20
```

## Example Output

```
╔══════════════════════════════════════════════════════════╗
║                   LOG SENTINEL REPORT                    ║
╠══════════════════════════════════════════════════════════╣
║ Files analyzed: 1                                        ║
║ Total lines:    14,832                                   ║
║ Time range:     2025-01-15 00:00 → 2025-01-15 23:59     ║
║ Error rate:     3.2% (475 errors)                        ║
╠══════════════════════════════════════════════════════════╣
║ SEVERITY BREAKDOWN                                       ║
║   DEBUG:   5,421 (36.5%)                                 ║
║   INFO:    8,936 (60.2%)                                 ║
║   WARNING:   475  (3.2%)                                 ║
║   ERROR:     142  (1.0%)                                 ║
╠══════════════════════════════════════════════════════════╣
║ TOP 5 ERROR PATTERNS                                     ║
║   1. Connection timeout to db-primary:5432     (x67)     ║
║   2. Rate limit exceeded for IP 10.0.x.x       (x45)     ║
║   3. SSL certificate verification failed       (x18)     ║
║   4. Out of memory in worker process           (x8)      ║
║   5. Disk usage above 90% threshold            (x4)      ║
╚══════════════════════════════════════════════════════════╝
```

## Supported Log Formats

| Format | Example |
|--------|---------|
| Syslog | `Jan 15 10:23:45 hostname sshd[1234]: Failed password` |
| Apache/Nginx | `192.168.1.1 - - [15/Jan/2025:10:23:45 +0000] "GET / HTTP/1.1" 200` |
| Python logging | `2025-01-15 10:23:45,123 - module.name - ERROR - message` |
| JSON | `{"timestamp":"2025-01-15T10:23:45Z","level":"error","msg":"..."}` |
| Generic | Auto-detected by timestamp and severity keywords |

## License

MIT License - see [LICENSE](LICENSE) for details.

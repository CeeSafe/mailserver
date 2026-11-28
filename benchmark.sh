#!/bin/bash

# CeeSafe Mailserver Refactoring Benchmark Suite
# Measures: compile time, binary size, test time, diagnostics count
# Captures metrics before and after refactoring for regression detection

set -eu

REPO_ROOT="/Users/kutty/dev/CeeSafeApps/mailserver"
BENCHMARK_DIR="${REPO_ROOT}/.benchmarks"
RESULTS_DIR="${BENCHMARK_DIR}/results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
RESULTS_FILE="${RESULTS_DIR}/benchmark_${TIMESTAMP}.json"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Ensure directories exist
mkdir -p "${RESULTS_DIR}" "${BENCHMARK_DIR}/builds"

# Function to run a command and measure time
measure_time() {
    local start=$(date +%s%N)
    "$@" > /dev/null 2>&1
    local end=$(date +%s%N)
    echo $((($end - $start) / 1000000))  # Convert to milliseconds
}

# Function to get file size in bytes
get_size() {
    if [ -f "$1" ]; then
        stat -f%z "$1" 2>/dev/null || stat -c%s "$1" 2>/dev/null || echo "0"
    else
        echo "0"
    fi
}

# Function to count diagnostics from ceesafec check
count_diagnostics() {
    local output=$(ceesafec check --diagnostics-format=json 2>&1 || true)
    echo "$output" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    if isinstance(data, list):
        print(len(data))
    elif isinstance(data, dict) and 'diagnostics' in data:
        print(len(data['diagnostics']))
    else:
        print(0)
except:
    print(0)
" 2>/dev/null || echo "0"
}

# Function to run all tests and measure time
measure_test_time() {
    local start=$(date +%s%N)
    local test_count=0
    local test_pass=0
    
    # Count and run tests
    for p in pkgs/*; do
        if [ -d "$p" ]; then
            if (cd "$p" && ceesafec test > /dev/null 2>&1); then
                test_pass=$((test_pass + 1))
            fi
            test_count=$((test_count + 1))
        fi
    done
    
    local end=$(date +%s%N)
    local duration=$((($end - $start) / 1000000))
    
    echo "{\"duration\": $duration, \"count\": $test_count, \"passed\": $test_pass}"
}

# Function to run complete benchmark
run_benchmark() {
    local label="${1:-baseline}"
    local git_commit="${2:-$(git rev-parse --short HEAD)}"
    local git_dirty="${3:-0}"
    
    echo -e "${BLUE}=== Running Benchmark: ${label} ===${NC}"
    echo "Git commit: ${git_commit}"
    echo "Timestamp: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    
    cd "${REPO_ROOT}"
    
    # 1. Count diagnostics before compilation
    echo -ne "${YELLOW}Checking diagnostics...${NC} "
    local diag_count=$(count_diagnostics)
    echo -e "${GREEN}${diag_count}${NC}"
    
    # 2. Measure check time
    echo -ne "${YELLOW}Measuring ceesafec check time...${NC} "
    local check_time=$(measure_time ceesafec check)
    echo -e "${GREEN}${check_time}ms${NC}"
    
    # 3. Measure build time
    echo -ne "${YELLOW}Measuring build time...${NC} "
    local build_time=$(measure_time ceesafec build -o "${BENCHMARK_DIR}/builds/mailserver_${label}")
    echo -e "${GREEN}${build_time}ms${NC}"
    
    # 4. Measure binary size
    echo -ne "${YELLOW}Measuring binary size...${NC} "
    local binary_path="${BENCHMARK_DIR}/builds/mailserver_${label}"
    local binary_size=$(get_size "${binary_path}")
    local binary_size_mb=$(echo "scale=2; ${binary_size} / 1024 / 1024" | bc)
    echo -e "${GREEN}${binary_size} bytes (${binary_size_mb}MB)${NC}"
    
    # 5. Measure test time
    echo -ne "${YELLOW}Running all tests...${NC} "
    local test_results=$(measure_test_time)
    echo -e "${GREEN}done${NC}"
    
    # 6. Measure format check
    echo -ne "${YELLOW}Checking formatting...${NC} "
    local format_issues=$(ceesafec fmt --check 2>&1 | wc -l || echo "0")
    echo -e "${GREEN}${format_issues} files${NC}"
    
    # Create benchmark result
    cat > "${RESULTS_FILE}" << EOF
{
  "benchmark": {
    "label": "${label}",
    "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
    "git_commit": "${git_commit}",
    "git_dirty": ${git_dirty},
    "ceesafec_version": "$(ceesafec --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || echo 'unknown')"
  },
  "metrics": {
    "diagnostics_count": ${diag_count},
    "check_time_ms": ${check_time},
    "build_time_ms": ${build_time},
    "binary_size_bytes": ${binary_size},
    "binary_size_mb": ${binary_size_mb},
    "test_results": ${test_results},
    "format_issues": ${format_issues}
  }
}
EOF
    
    echo -e "${GREEN}✓ Benchmark saved to: ${RESULTS_FILE}${NC}"
    return 0
}

# Function to compare two benchmarks
compare_benchmarks() {
    local before_file="${1}"
    local after_file="${2}"
    
    if [ ! -f "${before_file}" ] || [ ! -f "${after_file}" ]; then
        echo -e "${RED}Error: Missing benchmark files${NC}"
        return 1
    fi
    
    echo -e "\n${BLUE}=== Benchmark Comparison ===${NC}"
    
    python3 << 'PYTHON_SCRIPT'
import json
import sys
from pathlib import Path

before_file = sys.argv[1]
after_file = sys.argv[2]

with open(before_file) as f:
    before = json.load(f)
with open(after_file) as f:
    after = json.load(f)

before_metrics = before['metrics']
after_metrics = after['metrics']

def format_diff(before, after, unit="", percentage=False):
    diff = after - before
    if before == 0:
        percent_str = "N/A"
    else:
        percent = (diff / before) * 100
        percent_str = f"{percent:+.2f}%"
    
    status = "✓" if diff <= 0 else "✗"
    if percentage:
        return f"{status} {diff:+d}{unit} ({percent_str})"
    else:
        return f"{status} {diff:+.0f}{unit} ({percent_str})"

print(f"\nMetric                      Before    After     Change")
print("=" * 60)

metrics_to_check = [
    ("Diagnostics Count", "diagnostics_count", "", False),
    ("Check Time (ms)", "check_time_ms", "ms", False),
    ("Build Time (ms)", "build_time_ms", "ms", False),
    ("Binary Size (MB)", "binary_size_mb", "MB", False),
    ("Format Issues", "format_issues", "", False),
]

for label, key, unit, percent in metrics_to_check:
    before_val = before_metrics.get(key, 0)
    after_val = after_metrics.get(key, 0)
    diff_str = format_diff(before_val, after_val, unit, percent)
    print(f"{label:25} {before_val:>9.2f}  {after_val:>9.2f}   {diff_str}")

# Test results
print("\n" + "=" * 60)
print("Test Results:")
print("-" * 60)
before_tests = before_metrics.get("test_results", {})
after_tests = after_metrics.get("test_results", {})

print(f"Before: {before_tests.get('passed', 0)}/{before_tests.get('count', 0)} passed ({before_tests.get('duration', 0)}ms)")
print(f"After:  {after_tests.get('passed', 0)}/{after_tests.get('count', 0)} passed ({after_tests.get('duration', 0)}ms)")

# Summary
print("\n" + "=" * 60)
print("Summary:")
print("-" * 60)

regressions = []
improvements = []

for label, key, unit, _ in metrics_to_check:
    before_val = before_metrics.get(key, 0)
    after_val = after_metrics.get(key, 0)
    
    if key in ["check_time_ms", "build_time_ms", "binary_size_mb", "diagnostics_count"]:
        # Lower is better
        if after_val > before_val * 1.05:  # 5% threshold
            regressions.append(f"{label}: {after_val:.2f} (was {before_val:.2f})")
        elif after_val < before_val * 0.95:  # 5% improvement
            improvements.append(f"{label}: {after_val:.2f} (was {before_val:.2f})")

if regressions:
    print(f"\n⚠️  Potential Regressions:")
    for r in regressions:
        print(f"   - {r}")
else:
    print(f"\n✓ No performance regressions detected")

if improvements:
    print(f"\n✓ Improvements detected:")
    for imp in improvements:
        print(f"   + {imp}")

PYTHON_SCRIPT
}

# Main execution
main() {
    local command="${1:-run}"
    
    case "${command}" in
        run)
            # Get git status
            local git_commit=$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo "unknown")
            local git_dirty=0
            if ! git -C "${REPO_ROOT}" diff --quiet 2>/dev/null; then
                git_dirty=1
            fi
            
            local label="${2:-baseline}"
            run_benchmark "${label}" "${git_commit}" "${git_dirty}"
            ;;
        
        compare)
            if [ $# -lt 3 ]; then
                echo "Usage: $0 compare <before_file> <after_file>"
                echo "Example: $0 compare results/benchmark_20261128_000000.json results/benchmark_20261128_010000.json"
                return 1
            fi
            compare_benchmarks "$2" "$3"
            ;;
        
        list)
            echo "Available benchmark results:"
            ls -lh "${RESULTS_DIR}"/benchmark_*.json 2>/dev/null || echo "No benchmarks found"
            ;;
        
        clean)
            echo "Cleaning benchmark artifacts..."
            rm -rf "${BENCHMARK_DIR}/builds"
            mkdir -p "${BENCHMARK_DIR}/builds"
            echo "Cleaned builds directory"
            ;;
        
        help)
            echo "CeeSafe Mailserver Benchmark Suite"
            echo ""
            echo "Usage: $0 <command> [options]"
            echo ""
            echo "Commands:"
            echo "  run <label>              Run benchmark with given label (default: baseline)"
            echo "  compare <before> <after> Compare two benchmark results"
            echo "  list                     List all available benchmarks"
            echo "  clean                    Clean build artifacts"
            echo "  help                     Show this help message"
            echo ""
            echo "Examples:"
            echo "  # Run baseline benchmark"
            echo "  $0 run baseline"
            echo ""
            echo "  # Run after refactoring"
            echo "  $0 run after-refactoring"
            echo ""
            echo "  # Compare results"
            echo "  $0 compare results/benchmark_20261128_000000.json results/benchmark_20261128_010000.json"
            ;;
        
        *)
            echo "Unknown command: ${command}"
            echo "Run '$0 help' for usage information"
            return 1
            ;;
    esac
}

main "$@"

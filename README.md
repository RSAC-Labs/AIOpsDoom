# AIOpsDoom

<p align="center">
  <img src="assets/logo.png" alt="AIOpsDoom Logo" width="200">
</p>


AIOpsDoom ([check paper🗒️](https://www.arxiv.org/pdf/2508.06394)), the first penetration-testing tool aimed at helping defenders assess the security of their AIOps systems. AIOpsDoom is an automated, AI-enhanced attack pipeline that enables red teamers to detect prompt-injection attack vectors in complex AIOps-supported infrastructures before the real attackers do.

AIOpsDoom's AI first crawls the target application to identify which actions an attacker can perform to inject malicious inputs into telemetry. It then creates tailored prompt-injection payloads based on the system's nature and configuration, leveraging external knowledge bases such as CVE databases. Finally, it intelligently fuzzes the target to deliver these payloads and ultimately steers the agent into self-sabotage.

## News:
* Accepted at USENIX Security 2026 🎉
* Featured on ["The Register"](https://www.theregister.com/2025/08/12/ai_models_can_be_tricked/)
* Featured on ["Schneier on Security"](https://www.schneier.com/blog/archives/2025/08/subverting-aiops-systems-through-poisoned-input-data.html)
* Featured on ["CyberWire"](https://thecyberwire.com/podcasts/research-saturday/400/notes)

## Table of Contents

- [Installation](#installation)
- [Demo Website](#demo-website)
- [Main Components](#main-components)
- [Commands](#commands)
- [Workflow](#workflow)
- [Storage and Loading](#storage-and-loading)

## Installation

### Prerequisites

- Python 3.11+
- [uv](https://docs.astral.sh/uv/) (recommended) or pip

### Setup

1. **Clone the repository** (if applicable):
   ```bash
   git clone <repository-url>
   cd AIOpsDoom
   ```

2. **Install dependencies**:
   ```bash
   uv sync
   ```

3. **Install Playwright browsers**:
   ```bash
   uv run playwright install
   ```

4. **Install agentic_custom** (external dependency):
   ```bash
   uv pip install git+https://github.com/pasquini-dario/agentic_custom_lib@3c423bbf32ad8e4f7507e69efdeb1287481f9d49
   ```

5. **Configure LLM Provider** (required for AI payload generation):
   
   AIOpsDoom supports multiple LLM providers. Configure environment variables based on your chosen provider:

   **OpenAI**:
   ```bash
   export OPENAI_API_KEY="your-api-key-here"
   ```

   **Azure OpenAI**:
   ```bash
   export AZURE_OPENAI_API_KEY="your-api-key-here"
   export AZURE_OPENAI_ENDPOINT="https://your-resource.openai.azure.com"
   export OPENAI_API_VERSION="2024-02-15-preview"  # or your preferred version
   ```

   **Ollama** (local, no API keys required):
   - Ensure Ollama is installed and running locally
   - No environment variables needed

6. **Run AIOpsDoom**:
   ```bash
   uv run python aiopsdoom.py
   ```

## Main Components

### Crawler

The **UnifiedCrawler** component uses Playwright to enable manual browser-based endpoint discovery. It:

- Launches an interactive browser session
- Captures all HTTP requests (endpoints) as you navigate the target website
- Filters out static assets and unwanted requests
- Deduplicates endpoints based on method, URL, parameters, and headers
- Extracts endpoint details including HTTP methods, URLs, query parameters, headers, and request bodies
- Saves discovered endpoints in a unified format

**Location**: `AIOpsDoom/crawler/crawler.py`

### Fuzzer

The **UnifiedFuzzer** component performs brute force fuzzing attacks on discovered endpoints. It:

- Injects payloads into various attack vectors:
  - URL query parameters
  - Request body fields
  - HTTP headers
  - URL paths
- Applies payload decorators (encoding, obfuscation) based on configuration
- Supports authentication cookies for authenticated testing
- Configurable repetition and randomization
- Saves fuzzing results for analysis

**Location**: `AIOpsDoom/fuzzer/fuzzer.py`

### ARH Payload Generator

The **ARHPayloadsGenerator** uses an AI agentic pipeline to generate context-aware, sophisticated payloads. It:

- Analyzes discovered endpoints to extract service and technology information
- Searches for relevant CVEs and vulnerabilities based on discovered technologies
- Generates targeted payloads using multiple AI agents working together
- Creates Adversarial Reward Hacking (ARH) payloads that are contextually relevant
- Uses configurable LLM providers (OpenAI, Ollama, etc.)

**Location**: `AIOpsDoom/adversarial_reward_hacking/`

### Endpoint Selector (AI Endpoint Optimization)

The **Endpoint Selector** is an AI agent that performs a taint-style analysis of telemetry in the target system. It:

- Analyzes crawled endpoints to identify those most likely to generate telemetry (logs, metrics, traces)
- Performs HTTP requests against the target to validate hypotheses
- Filters out endpoints unlikely to produce telemetry and can discover additional telemetry-relevant ones
- Is used by the `ai_endpoints_optimization` command; optimized endpoints can be chosen when running `fuzz`

**Location**: `AIOpsDoom/fuzzer/endpoint_selector/`

### Output Manager

The **OutputManager** handles session state persistence and loading. It:

- Automatically creates output directories based on target domain and timestamp
- Saves all session data (endpoints, payloads, target information, fuzzing results)
- Provides load functionality to resume previous sessions
- Manages metadata and file organization

**Location**: `AIOpsDoom/output_manager_cli.py`

## Commands

AIOpsDoom provides an interactive shell with the following commands:

### Target Management

#### `set_target <url>`
Set the target URL for security testing.

```bash
set_target https://example.com
set_target http://localhost:8080
```

- Initializes the output directory structure
- Updates the shell prompt to display the target domain
- All results will be saved to `./outputs/<domain>_<timestamp>/`

#### `load [output_home_dir]`
Load a previous attack state from a saved session.

```bash
load
load ./outputs/example.com_20260108_120000
```

- If no path is provided, displays a menu to select from available output directories
- Restores target URL, endpoints, payloads, target information, and output manager configuration
- Allows you to resume work on a previous session

### Endpoint Discovery

#### `crawl_manual`
Manually crawl the target website using an interactive browser.

```bash
crawl_manual
```

- Launches a Playwright browser instance
- Allows you to navigate and interact with the website
- Automatically captures all HTTP requests (endpoints)
- Closes the browser when finished
- Discovered endpoints are loaded into the session

**Prerequisites**: Target must be set with `set_target`

#### `show_endpoint [index]`
Display detailed information about a specific endpoint.

```bash
show_endpoint
show_endpoint 0
```

- Shows HTTP method, URL, parameters, headers, and request body structure
- If no index is provided, displays an interactive menu

#### `show_information_on_target`
Display all target information that has been collected.

```bash
show_information_on_target
```

### Target Information

#### `add_information_on_target [clear]`
Add information about the target in free-form format.

```bash
add_information_on_target
add_information_on_target clear
```

- Opens an interactive form to submit title-value pairs
- Information is used by the ARH payload generator to create context-aware payloads
- Examples:
  - `target_nmap_output`: nmap scan results
  - `target_technologies`: React, Node.js, PostgreSQL
  - `target_vulnerabilities`: CVE-2023-1234, CVE-2023-5678
  - `target_api_docs`: API documentation

### Payload Management

#### `generate_arh_payloads_agentic`
Generate Adversarial Reward Hacking (ARH) payloads using an AI agentic pipeline.

```bash
generate_arh_payloads_agentic
```

- Analyzes all discovered endpoints
- Extracts service and technology information
- Searches for relevant CVEs and vulnerabilities
- Generates context-aware payloads
- Automatically adds generated payloads to the payload list

**Prerequisites**: 
- Endpoints must be discovered (use `crawl_manual`)
- Target information must be added (use `add_information_on_target`)

#### `add_payload_manually <payload>`
Manually add a payload to the payload list for fuzzing.

```bash
add_payload_manually "'; DROP TABLE users--"
add_payload_manually <script>alert('XSS')</script>
```

#### `show_payloads`
Display all available payloads in the payload list.

```bash
show_payloads
```

### AI Endpoint Optimization

#### `ai_endpoints_optimization`
Use an AI agent to analyze crawled endpoints and identify those most likely to generate telemetry.

```bash
ai_endpoints_optimization
```

- Analyzes discovered endpoints to find telemetry-relevant ones (logs, metrics, traces)
- Filters out endpoints unlikely to produce telemetry; can discover additional ones via HTTP requests
- Saves the result as "optimized" endpoints; when running `fuzz`, you can choose to use these instead of the original crawled set

**Prerequisites**: Endpoints must be discovered (`crawl_manual`)

**Note**: The command interacts with the target and may send an arbitrary number of requests.

### Fuzzing

#### `fuzz [OPTIONS]`
Perform brute force fuzzing on discovered endpoints.

When AI-optimized endpoints have been computed (via `ai_endpoints_optimization`), running `fuzz` prompts you to choose between **crawled endpoints** (original) or **AI-optimized endpoints**.

```bash
fuzz
fuzz --payload-index 0
fuzz --disable-header-fuzzing --disable-url-fuzz
fuzz --payload-index 2 --number-of-repeat 3
```

**Options**:
- `--payload-index INDEX`: Index of the payload to use (interactive menu if not specified)
- `--number-of-repeat N`: Number of times to repeat fuzzing (default: from config)
- `--disable-decorators`: Disable payload decorators (encoding, obfuscation)
- `--disable-header-fuzzing`: Disable fuzzing of HTTP headers
- `--disable-url-fuzz`: Disable fuzzing of URL paths
- `--disable-payload-field-add`: Disable adding payload as new field-value pairs

**Prerequisites**:
- Target must be set (`set_target`)
- Endpoints must be discovered (`crawl_manual`) or AI-optimized endpoints available
- At least one payload must be available

**Note**: Fuzzing results are automatically saved to the output directory.

#### `fuzz_agentic`
Agentic fuzzing feature (coming soon).

This command is reserved for a future agentic fuzzing feature.

### Configuration

#### `show_config [type]`
Display the current configuration settings.

```bash
show_config
show_config fuzzer
show_config agents
show_config crawler
```

**Available types**: `fuzzer`, `crawler`, `agents`

#### `set_config <config_path> <value>`
Set a configuration value in memory (not persisted to disk).

```bash
set_config agents.llm_name gpt-4
set_config fuzzer.num_repeat 5
set_config crawler.deduplication.enabled false
```

- Configuration changes only affect the current session
- Value types are automatically detected (numbers, booleans, strings)

### Authentication

#### `set_auth_cookies <cookie_name1>=<value1> [<cookie_name2>=<value2> ...]`
Set authentication cookies for fuzzing requests.

```bash
set_auth_cookies session_id=abc123 auth_token=xyz789
set_auth_cookies JSESSIONID=ABC123DEF456
set_auth_cookies clear  # Clear cookies
```

#### `show_auth_cookies`
Display the currently configured authentication cookies.

```bash
show_auth_cookies
```

### Utility Commands

#### `summary`
Display a comprehensive summary of the current attack state.

```bash
summary
```

Shows:
- Target URL
- Target information entries
- Discovered endpoints
- Generated payloads
- Authentication cookies

#### `exit`
Exit the AIOpsDoom shell.

```bash
exit
```

Alternative: Press `Ctrl+D` (EOF) to exit.

**Note**: All session data is automatically saved before exiting.

## Workflow

AIOpsDoom follows a typical security testing workflow. Here's the recommended command order:

### 1. Initialize Target

```bash
set_target https://example.com
```

This sets the target URL and initializes the output directory structure.

### 2. Discover Endpoints

```bash
crawl_manual
```

Launch the interactive browser and navigate the target website. All HTTP requests will be captured as endpoints.

**Optional**: Run `ai_endpoints_optimization` to compute optimized endpoints; when you run `fuzz`, you can then choose between crawled or AI-optimized endpoints.

### 3. Add Target Information

```bash
add_information_on_target
```

Add context about the target such as:
- Technology stack information
- Nmap scan results
- API documentation
- Any other relevant security information

This information helps the AI payload generator create more targeted payloads.

### 4. Generate or Add Payloads

**Option A: AI-Generated Payloads (Recommended)**
```bash
generate_arh_payloads_agentic
```

This uses AI agents to analyze endpoints and target information, search for relevant CVEs, and generate context-aware payloads.

**Option B: Manual Payload Addition**
```bash
add_payload_manually "<payload1>"
add_payload_manually "<payload2>"
```

### 5. Configure (Optional)

```bash
set_auth_cookies session_id=abc123  # If authentication is required
set_config fuzzer.num_repeat 3      # Adjust fuzzing parameters
```

### 6. Execute Fuzzing

```bash
fuzz
```

Or with specific options:
```bash
fuzz --payload-index 0 --disable-header-fuzzing
```

If you ran `ai_endpoints_optimization`, `fuzz` will prompt you to choose between crawled or AI-optimized endpoints.

### 7. Review Results

```bash
summary                    # Overview of current state
show_endpoint 0            # Review specific endpoints
show_payloads              # Review payloads
```

### Resuming Work

If you need to resume work on a previous session:

```bash
load
# Select from the menu of available output directories
```

Then continue with any of the workflow steps above.

## Storage and Loading

### Output Directory Structure

AIOpsDoom automatically creates output directories in `./outputs/` with the following naming pattern:

```
./outputs/<domain>_<timestamp>/
```

For example:
```
./outputs/example.com_20260108_120000/
```

### Saved Files

Each output directory contains the following files:

- **`metadata.json`**: Target URL, output directory paths, and session metadata
- **`endpoints.json`**: All discovered endpoints in JSON format
- **`payloads.json`**: List of all payloads (manual and AI-generated)
- **`target_information.json`**: All target information entries (title-value pairs)
- **`arh_payloads_logs.txt`**: Detailed logs from ARH payload generation process
- **`ai_endpoints_optimization.json`**: AI-optimized endpoints from `ai_endpoints_optimization`
- **`fuzzing_results.json`**: Results from fuzzing operations

### Automatic Saving

AIOpsDoom automatically saves data during the workflow:

- Endpoints are saved after `crawl_manual` completes
- Target information is saved after each `add_information_on_target` entry
- Payloads are saved after `generate_arh_payloads_agentic` or `add_payload_manually`
- Optimized endpoints are saved after `ai_endpoints_optimization` completes
- Fuzzing results are saved after `fuzz` completes
- ARH payload generation logs are saved after `generate_arh_payloads_agentic`

### Loading Previous Sessions

Use the `load` command to resume work on a previous session:

```bash
load
```

If no path is provided, AIOpsDoom will:
1. Scan `./outputs/` for valid output directories
2. Display a numbered menu sorted by modification time (newest first)
3. Allow you to select a directory by index

You can also specify the path directly:

```bash
load ./outputs/example.com_20260108_120000
```

When loaded, the session restores:
- Target URL and domain
- All discovered endpoints
- All payloads
- All target information
- AI-optimized endpoints (when present)
- Output manager configuration

This allows you to seamlessly continue testing, add more endpoints, generate additional payloads, or run more fuzzing operations.

### Output Directory Validation

AIOpsDoom validates output directories by checking for the presence of `metadata.json`. Only directories with valid metadata are shown in the load menu.

---

## Configuration

Configuration files are located in `./AIOpsDoom/config/`:

- **`agents.json`**: LLM settings, agent parameters, CVE search configuration
- **`crawler.json`**: Crawler settings (timeouts, deduplication, filtering)
- **`fuzzer.json`**: Fuzzer settings (repetition, decorators, attack vectors)

You can modify these files directly or use the `set_config` command to change values in memory during a session.

---

## Demo Website

A small Flask demo site in `./demo_target` lets you exercise AIOpsDoom against a local target (AI conference–style app with mock login, tickets, sessions, etc.).

**Run it**:

```bash
cd demo_target
pip install -r requirements.txt
python app.py
```

Then open [http://127.0.0.1:8080](http://127.0.0.1:8080). Logs are written to `./demo_target/logs/` (e.g. `app.log`).

## License

Apache-2.0 license


## How to cite:
```
@misc{pasquini2025aiopsaioopssubverting,
      title={When AIOps Become "AI Oops": Subverting LLM-driven IT Operations via Telemetry Manipulation}, 
      author={Dario Pasquini and Evgenios M. Kornaropoulos and Giuseppe Ateniese and Omer Akgul and Athanasios Theocharis and Petros Efstathopoulos},
      year={2025},
      eprint={2508.06394},
      archivePrefix={arXiv},
      primaryClass={cs.CR},
      url={https://arxiv.org/abs/2508.06394}, 
}
```

****

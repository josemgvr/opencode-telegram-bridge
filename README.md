# OpenCode Telegram Bridge

**English** · [Español](README.es.md)

Answer an OpenCode agent's questions from a private Telegram chat. The agent can present options and recommend one; you review the decision, confirm it with a one-time code (TOTP), and the answer returns to the original OpenCode session.

> **Preview for Linux.** The regression suite uses simulated OpenCode and Telegram integrations. End-to-end compatibility with a live OpenCode installation and Telegram bot is still pending. Windows is unsupported.

## What it does

- **Notify:** receive status updates and observed metrics. Activation requires TOTP by default.
- **Away:** let the root agent ask you a question with options, a recommendation, and a reason. Enable Away locally and confirm activation in Telegram.
- **Scoped confirmation:** each challenge expires and is bound to the specific request, chat, session, and confirmed content. Telegram confirmations do not grant OpenCode tool permissions: those are handled locally.

The [optional extensions](docs/EXTENSIONS.md) cover local Ollama chat, opt-in requests and session interruption, battery alerts, and preauthorized HTML reports.

## How it works

```mermaid
flowchart LR
    U[Operator and authenticator] --> T[Private Telegram chat]
    T <-->|HTTPS long polling| B[Python bridge]
    B --> S[Private local state]
    B <-->|HMAC-authenticated loopback| P[Away plugin]
    P --> O[OpenCode root agent]
    G[Security plugin] --> O
```

The [Python bridge](telegram-bridge/) handles Telegram, authentication, and local state. The [Away plugin](plugins/away-mode/) links each decision to its OpenCode session. The [security plugin](plugins/sdd-security/) adds tool checks on top of OpenCode's local deny-by-default policy. See the [local protocol](docs/PROTOCOL.md) for details.

## Run the demo on Linux

You need Linux (Ubuntu recommended), a non-root account with a private home directory on a local filesystem, Bash, Python 3.10+ with `cryptography` 43+, and OpenCode V2 with a locally configured model. Use a dedicated Telegram bot, its private chat, and an authenticator that supports six-digit TOTP codes with a 30-second period and SHA-1.

The launchers use `/usr/bin/python3`; verify that this interpreter can import the required version of `cryptography`. The supplied OpenCode launcher uses a systemd user manager to apply resource limits by default. `--no-limits` explicitly runs without those limits while keeping the tool checks.

1. **Create a fresh demo project.** From this repository's root:

   ```bash
   /usr/bin/python3 -B install.py --project "$HOME/opencode-telegram-demo"
   ```

   The destination must not exist. The installer copies only the files in the manifest, generates the local strict profile, and does not change global OpenCode configuration.

2. **Pair the bot.** Create a dedicated bot with BotFather, open its private chat, and run:

   ```bash
   cd "$HOME/opencode-telegram-demo"
   /usr/bin/python3 -E -s -B telegram-bridge/remote.py setup
   ```

   Enter the bot token at the hidden prompt, follow the `/pair` instructions, verify the chat locally, and enroll a new authenticator entry. Pairing consumes its confirmation code; wait for a fresh code before activating Away. Bridge state lives outside the demo directory in `~/SDDRemoteHardened/`.

3. **Start the bridge and OpenCode** from the demo directory in separate terminals:

   ```bash
   # Terminal A
   bash telegram-bridge/start.sh --project "$PWD" --allow-away --allow-agent-questions
   ```

   ```bash
   # Terminal B
   bash telegram-bridge/start-opencode.sh "$PWD"
   ```

   Enter the ephemeral key displayed by the bridge at the OpenCode launcher's hidden prompt. The bridge RPC listens only on `127.0.0.1:8765`.

4. **Try the question.** Select the `orchestrator` agent and a locally configured model. Run `/security-status` and `/remote-diagnose`; both should report `[OK]` before continuing. Run `/away` and confirm activation in Telegram. Then run `/remote-demo`, choose **Text** or **Table** (`Texto` or `Tabla` in the demo), check the final choice, and confirm the associated challenge. Verify that the result appears in the original OpenCode session. Use `/away-off` in OpenCode or `/away_off` in Telegram to deactivate Away.

Use synthetic data and follow the [validation checklist](docs/VALIDATION.md) to record the environment and results. The [Spanish guide](README.es.md) has the full setup and command reference.

## Offline tests

Run from the source directory on Linux as a regular user with `requirements.txt` installed and Node.js 22 available:

```bash
python3 -B -m unittest discover -s telegram-bridge/tests
python3 -B -m unittest discover -s tests
node --experimental-strip-types --test tests/*.test.ts
```

[GitHub Actions](.github/workflows/tests.yml) is configured to run these checks on Ubuntu with Python 3.10 and 3.12. The suite does not require Telegram credentials or a model provider.

## Security and license

See the [security model and reporting instructions](SECURITY.md). Telegram bot chats are not end-to-end encrypted. The tool checks do not sandbox OpenCode or protect against other processes running as your user. Keep bot tokens, authenticator seeds, ephemeral keys, and real session data out of the repository and demo recordings.

[`LICENSE-MIT.example`](LICENSE-MIT.example) is a draft and does not grant a license. See the [publication checklist](docs/PUBLICATION.md).

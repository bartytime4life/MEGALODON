# Connecting an agent to guardian requests

**Status: December 22, 2026.** The connection below was tried over a real SSH
login on one test machine, with a standard MCP client in place of an agent.
No AI agent, model or second computer has been used with it. Build it in the
[isolated lab](lab-setup.md) first.

[Guardian requests](guardian.md) let an AI agent ask for a response that you
approve. This page connects an agent on **another machine**, so that it can
make those four calls and nothing else.

```text
lab-guardian (agent)                       lab-target (runs MEGALODON)
AI agent -> guardian_mcp.py -> ssh  =====>  megalodon guardian intake
                                            you: guardian show / approve
                                            megalodon enforce run
```

Never install the agent on the computer it helps protect. An agent that
controls a desktop and a terminal there could go around every check.

## What the agent gets

`tools/guardian_mcp.py` is one file with no dependencies. It offers four
tools over the Model Context Protocol (MCP):

| Tool | Guardian call |
| --- | --- |
| `list_incidents` | `incidents` |
| `read_case` | `case` |
| `request_action` | `request` |
| `read_outcome` | `outcome` |

It checks each call against a fixed schema and sends it as one JSON object.
Nothing the model writes becomes part of the SSH command. The adapter holds no
authority: the protected computer checks everything again.

On the protected computer, `megalodon guardian intake` reads one call of at
most 4,096 bytes and answers it. It has no call for approving, enabling or
reading a real target, and its errors are fixed codes without local names.

## Set up the protected computer

Do this as root, on `lab-target`. Turn guardian requests on first, as
[the guide](guardian.md#what-you-do) describes.

1. **Create an account for the connection**, with no password:

   ```bash
   sudo useradd --system --create-home --home-dir /var/lib/megalodon-guardian --shell /bin/sh megalodon-guardian
   ```

2. **Let it run one command as root**, and only that. Create
   `/etc/sudoers.d/megalodon-guardian` with `sudo visudo -f`:

   ```text
   megalodon-guardian ALL=(root) NOPASSWD: /usr/local/bin/megalodon guardian intake
   ```

   Use the full path of your own `megalodon`. The program and every folder
   above it must belong to root and be writable only by root. Root is needed
   when the [scheduler](scheduling.md) runs enforcement as root.

3. **Restrict its login.** Create
   `/etc/ssh/sshd_config.d/60-megalodon-guardian.conf`:

   ```text
   Match User megalodon-guardian
       AuthenticationMethods publickey
       AuthorizedKeysFile /etc/ssh/megalodon-guardian.keys
       ForceCommand sudo -n -H /usr/local/bin/megalodon guardian intake
       PermitTTY no
       PermitUserRC no
       DisableForwarding yes
   ```

4. **Add the agent machine's public key** to
   `/etc/ssh/megalodon-guardian.keys`, owned by root:

   ```text
   from="10.77.0.30",restrict ssh-ed25519 AAAA... guardian
   ```

5. **Check and reload:**

   ```bash
   sudo sshd -t && sudo systemctl reload ssh
   ```

## Check it before any agent uses it

On `lab-guardian`, as the account that will run the adapter:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/megalodon-guardian
```

```bash
echo '{"schema":"megalodon-guardian-call-v1","call":"incidents"}' | ssh -T -i ~/.ssh/megalodon-guardian -o BatchMode=yes megalodon-guardian@10.77.0.20
```

The first login asks you to confirm the host key, so run it once without
`-o BatchMode=yes` and compare the key with the one on `lab-target`.

| Try | Must show |
| --- | --- |
| The command above | A JSON answer with `"status": "ok"`, or `GUARDIAN_OFF` |
| The same `ssh` command followed by `id` | A JSON answer, never the output of `id` |
| `ssh -tt` with the same key | `PTY allocation request failed` |
| `ssh -N -L 9999:127.0.0.1:22` with the same key, then connect to port 9999 | `administratively prohibited` |

## Give the tools to NOCA

These commands come from NVIDIA NOCA's own documentation at commit
`e26b0e9b`. They have **not** been run with MEGALODON.

1. **Install NOCA on `lab-guardian` only**, by its quickstart, while that VM
   still has internet. Then move the VM to the lab network.
2. **Use a local model**, so incident details stay in your lab. NOCA accepts a
   server on its own machine:

   ```bash
   noca router provider create --name lab-model --type local --base-url http://127.0.0.1:PORT/v1
   ```

3. **Register the adapter to run on the NOCA host**, not in the agent's
   sandbox, so that the agent never holds the SSH key:

   ```bash
   noca mcp add guardian --execution-host host --command python3 \
     --summary 'Read incidents on the protected computer and ask its owner to approve one response' \
     -- /opt/megalodon/guardian_mcp.py -- ssh -T -i /home/USER/.ssh/megalodon-guardian -o BatchMode=yes megalodon-guardian@10.77.0.20
   ```

   ```bash
   noca mcp check guardian
   ```

   The check should report four tools.
4. **Link only an empty, disposable desktop VM.** NOCA needs a linked desktop
   to run a task. Never link `lab-target`, your own PC or a machine with saved
   logins.
5. **Keep NOCA's own tool approvals on.** Do not start tasks with
   `--approve-tools`.

## Turn it off

`megalodon guardian disable` refuses every call at once and withdraws approved
requests not yet carried out. To cut the connection too, empty
`/etc/ssh/megalodon-guardian.keys`.

## Limits

* **This limits what a connected agent can ask.** It does not isolate the
  agent's own machine. Lab isolation does that.
* **The adapter does not make an agent accurate.** A wrong request looks like
  any other request. Read the target before you approve.
* **Reading calls are not rate limited**, apart from the size and 10-second
  limits on each. Requests are: 16 waiting and 60 attempts an hour.
* **A sudo or SSH mistake can widen access.** Run the checks above after every
  change to those files.

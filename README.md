# garlic-worker

PS4 and PS5 save processing worker for [garlicsaves.com](https://garlicsaves.com). Handles decrypt, encrypt, resign, and re-region operations on jailbroken consoles.

## Setup

1. Sign in to the [Contribute page](https://garlicsaves.com/contribute).
2. Download the correct worker for your console from [Releases](https://github.com/earthonion/garlic-worker/releases):
   - `garlic-worker-ps4.elf` for PS4
   - `garlic-worker-ps5.elf` for PS5
3. Generate a worker key as described below.
4. Create `/data/garlic/` on your console and save `config.ini` there. The worker also creates a default config on its first launch that you can edit.
5. Make sure your console is jailbroken and running a payload loader:
   - [PS4 elfldr](https://github.com/ps4-payload-dev/elfldr)
   - [PS5 elfldr](https://github.com/ps5-payload-dev/elfldr) (port 9021)
6. Send the ELF to your console, replacing `<CONSOLE_IP>` and the filename as appropriate:

   ```bash
   cat garlic-worker-ps5.elf | nc -w 2 <CONSOLE_IP> 9021
   ```

   The worker displays a notification and starts polling for jobs.

### Start automatically

- **PS5:** add the ELF to your Y2JB `autoloader.txt` so the worker runs in the background while you play games.
- **PS4:** add it to your Vue-After-Free `config.json`.
- Disable automatic rest mode in **Settings → Power Save Settings** so the worker stays running.
- To reduce resource usage, increase `pollInterval` to `60` or `120`.

## Worker key

Generate a named worker key on the [Contribute page](https://garlicsaves.com/contribute). **Copy it immediately—it is only shown once.**

Save `/data/garlic/config.ini` with your key:

```ini
serverHost=garlicsaves.com
serverPort=80
workerKey=PASTE_YOUR_WORKER_KEY_HERE
pollInterval=30
```

Keep the key private. Do not post it in Discord, screenshots, logs, or source control. If it is exposed, revoke it on the Contribute page and generate a replacement. Suspended keys can be reactivated there. Key generation may be disabled temporarily; existing keys continue to work.

## Logs

The live log stream is available on TCP port **9089**:

```bash
nc <CONSOLE_IP> 9089
```

The worker also writes logs to `/data/garlic/log.txt`. Port **9021** is only for payload loading.

## Credits

- [@c0w-ar](https://github.com/c0w-ar) for reverse engineering the PS5 save process
- [@hzhreal](https://github.com/hzhreal) for making HTOS
- [@Team-Alua](https://github.com/Team-Alua) for cecie.nim

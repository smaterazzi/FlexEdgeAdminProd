# Remote agent installer for Windows (PowerShell 5.1 or later). Served,
# rendered, by GET /agent/install.ps1:
#
#   [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
#   $env:AGENT_SERVER_URL='https://SERVER'; $env:AGENT_ENROLL_TOKEN='et_...'; $env:AGENT_NAME='win-a'
#   irm 'https://SERVER/agent/install.ps1' | iex
#
# UNVERIFIED on a real Windows machine: written from documentation. The
# download / verify / settings / enrollment steps were run with PowerShell 7
# on macOS; the scheduled-task and file-permission steps were not.
#
# Environment:
#   AGENT_SERVER_URL     server base URL (default: the server that served this file)
#   AGENT_ENROLL_TOKEN   the ONE-TIME enrollment token (valid 15 min, single use).
#                        Redeemed on this machine; the key goes into
#                        %USERPROFILE%\.remote-agent\key-<name>, never into
#                        agent.env or the scheduled task. That folder and the
#                        install dir are restricted to this user, SYSTEM and
#                        Administrators; the install stops if they cannot be.
#   AGENT_NAME           agent label (default: the computer name)
#   AGENT_HOME           install dir (default %USERPROFILE%\remote-agent)
#   AGENT_AT_STARTUP     1 = start when Windows boots, with nobody logged on
#                        (needs an elevated PowerShell). Default: start when
#                        this user logs on.
#   AGENT_EXECUTORS      optional "module[:setup]" with project executors
#   AGENT_NO_AUTO_INSTALL  1 = never install Python; stop and say how instead
#
# The one requirement is Python 3.9+. When it is missing the installer adds
# it for this user (no administrator rights): through winget, else the
# python.org installer, run only if its sha256 is the known release's. It
# first checks that the Portal is reachable, and at the end says whether the
# OpenSSH client (needed only for switch queries) is present and recent.
#
# Zero dependencies beyond Python 3.9+. The installer downloads the agent
# script (checking X-Agent-Script-Version against its sha256), writes
# agent.env, enrolls, then registers a scheduled task that keeps the agent
# running. Re-running it updates the script and the task: it is idempotent.
#
# Everything runs inside one script block: a truncated download does not
# parse, so it never executes half an install. Errors are thrown, never
# `exit` (that would close the PowerShell window this was pasted into).

& {
    $ErrorActionPreference = 'Stop'
    $DefaultServerUrl = @@AGENT_SERVER_URL@@
    $DefaultName = @@AGENT_NAME@@
    $DefaultToken = @@AGENT_ENROLL_TOKEN@@

    function Say($Message) { Write-Host "remote-agent: $Message" }
    function Pick($First, $Second) { if ($First) { $First } else { $Second } }
    # Native programs: Windows PowerShell 5.1 turns their stderr into
    # terminating errors under 'Stop'. The caller checks $LASTEXITCODE.
    function Native([scriptblock]$Block) { $ErrorActionPreference = 'Continue'; & $Block }

    $OnWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
    $Server = (Pick $env:AGENT_SERVER_URL $DefaultServerUrl).TrimEnd('/')
    $Token = Pick $env:AGENT_ENROLL_TOKEN $DefaultToken
    $Name = Pick (Pick $env:AGENT_NAME $DefaultName) ([Environment]::MachineName)
    if (-not $Server) { throw 'remote-agent: AGENT_SERVER_URL is required' }
    if (-not $Token) { throw 'remote-agent: AGENT_ENROLL_TOKEN is required (Admin > Agents > New agent)' }
    $Slug = ($Name -replace '[^A-Za-z0-9_-]+', '-').Trim('-')
    if ($Slug.Length -gt 40) { $Slug = $Slug.Substring(0, 40) }
    if (-not $Slug) { $Slug = 'agent' }
    $TaskName = "remote-agent-$Slug"
    $AtStartup = $OnWindows -and ($env:AGENT_AT_STARTUP -eq '1')
    if ($OnWindows) {
        $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $User = $Identity.Name
        $Sid = $Identity.User.Value
        $Elevated = (New-Object Security.Principal.WindowsPrincipal $Identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        # Checked before anything else: the token must not be used up by an install that cannot finish.
        if ($AtStartup -and -not $Elevated) {
            throw 'remote-agent: AGENT_AT_STARTUP=1 needs PowerShell started with "Run as administrator"'
        }
    }

    if ($OnWindows -and [Environment]::OSVersion.Version.Major -lt 10) {
        throw 'remote-agent: Windows 10 / Windows Server 2016 or later is required'
    }

    # 0a. Can this machine reach the Portal? Said now, in plain words, not as a failed download later.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try {
        (New-Object System.Net.WebClient).DownloadString("$Server/agent/version") | Out-Null
    } catch {
        throw ("remote-agent: cannot reach $Server from this machine ($($_.Exception.GetBaseException().Message)). " +
               'Check the address, DNS, the proxy / firewall (outbound HTTPS must be allowed) and that the ' +
               "server's certificate is trusted here. Nothing was installed; the token was not used.")
    }

    # 0b. Python 3.9+ (the real interpreter path, not the py launcher or a Store
    # alias). Missing on Windows: installed for this user, no administrator rights.
    $PythonVersion = '3.14.11'
    $PythonSha256 = @{   # python.org/ftp/python/3.14.11/python-3.14.11-<arch>.exe
        amd64 = '6151191bc5710e215e92edd214056313415330105e563c8028b78054539dabae'
        arm64 = '8cdefcf24ce2315a4c36d39a635fa89662d361abcf8a4f9409b45643d5e2742e'
    }
    $PythonHelp = ('install Python 3.9 or later yourself, then run this line again (the token is still unused): ' +
                   'https://www.python.org/downloads/windows/ (tick "Add python.exe to PATH"), or ' +
                   'winget install -e --id Python.Python.3.14 --scope user')

    function Find-Python {
        $Probe = 'import sys; print(sys.executable) if sys.version_info >= (3, 9) else sys.exit(1)'
        $Candidates = @(@{ Exe = 'py'; Args = @('-3') }, @{ Exe = 'python'; Args = @() }, @{ Exe = 'python3'; Args = @() })
        if ($OnWindows) {
            # Installed but not on PATH (or installed a moment ago): the standard folders, newest first.
            $Roots = @()
            if ($env:LOCALAPPDATA) { $Roots += Join-Path $env:LOCALAPPDATA 'Programs\Python' }
            if ($env:ProgramFiles) { $Roots += $env:ProgramFiles }
            $Candidates += @($Roots | Get-ChildItem -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue |
                Sort-Object { [int]($_.Name -replace '\D', '') } -Descending |
                ForEach-Object { @{ Exe = (Join-Path $_.FullName 'python.exe'); Args = @() } })
        }
        foreach ($Candidate in $Candidates) {
            if (-not (Get-Command $Candidate.Exe -ErrorAction SilentlyContinue)) { continue }
            $CandidateArgs = $Candidate.Args
            $Found = Native { & $Candidate.Exe @CandidateArgs -I -c $Probe 2>$null } | Select-Object -Last 1
            if ($LASTEXITCODE -eq 0 -and $Found -and (Test-Path -LiteralPath "$Found".Trim())) { return "$Found".Trim() }
        }
    }

    function Install-Python {
        Say "Python 3.9 or later not found: installing Python $PythonVersion for this user (AGENT_NO_AUTO_INSTALL=1 turns this off)"
        if (Get-Command winget -ErrorAction SilentlyContinue) {
            Native { winget install -e --id Python.Python.3.14 --scope user --silent --accept-package-agreements --accept-source-agreements | Out-Host }
            if ($LASTEXITCODE -eq 0) { return }
            Say "winget could not install it (exit $LASTEXITCODE); trying the installer from python.org"
        }
        $Arch = "$(Pick $env:PROCESSOR_ARCHITEW6432 $env:PROCESSOR_ARCHITECTURE)".ToLower()
        if (-not $PythonSha256.ContainsKey($Arch)) { Say "no automatic Python install for this processor type ($Arch)"; return }
        # A new folder under this user's TEMP; the file is run only if it is byte for byte the known release.
        $Dir = Join-Path ([IO.Path]::GetTempPath()) ('remote-agent-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $Dir | Out-Null
        try {
            $Exe = Join-Path $Dir "python-$PythonVersion-$Arch.exe"
            Say "downloading https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-$Arch.exe"
            (New-Object System.Net.WebClient).DownloadFile("https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-$Arch.exe", $Exe)
            $Sum = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLower()
            if ($Sum -ne $PythonSha256[$Arch]) { Say "the download does not match the known Python $PythonVersion release (sha256 $Sum): not run"; return }
            $Setup = Start-Process -FilePath $Exe -Wait -PassThru -ArgumentList @(
                '/quiet', 'InstallAllUsers=0', 'InstallLauncherAllUsers=0', 'PrependPath=1',
                'Include_launcher=1', 'Include_test=0', 'Include_doc=0')
            if ($Setup.ExitCode -ne 0) { Say "the Python installer ended with code $($Setup.ExitCode)" }
        } catch {
            Say "automatic Python install failed: $($_.Exception.Message)"
        } finally {
            Remove-Item -LiteralPath $Dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $Py = Find-Python
    if (-not $Py -and $OnWindows -and $env:AGENT_NO_AUTO_INSTALL -ne '1') {
        Install-Python
        # This session's PATH predates the install.
        $env:Path = (@([Environment]::GetEnvironmentVariable('Path', 'Machine'),
                       [Environment]::GetEnvironmentVariable('Path', 'User')) | Where-Object { $_ }) -join ';'
        $Py = Find-Python
        if ($Py) { Say "using Python at $Py" }
    }
    if (-not $Py) { throw "remote-agent: Python 3.9 or later not found - $PythonHelp" }

    $HomeDir = Pick $env:AGENT_HOME (Join-Path $HOME 'remote-agent')
    $KeyDir = Join-Path $HOME '.remote-agent'
    New-Item -ItemType Directory -Force -Path $HomeDir, $KeyDir | Out-Null
    $HomeDir = (Resolve-Path -LiteralPath $HomeDir).Path
    $Script = Join-Path $HomeDir 'remote_agent.py'
    $EnvFile = Join-Path $HomeDir 'agent.env'
    $LogFile = Join-Path $HomeDir 'agent.log'
    # Windows has no file modes: the key is private only inside a folder
    # protected below, so a key file anywhere else is refused.
    if ($OnWindows -and $env:AGENT_KEY_FILE) {
        # Directly in one of the two folders (no subfolder), and from here on
        # the exact path that was checked is the one used.
        $KeyPath = [IO.Path]::GetFullPath($env:AGENT_KEY_FILE)
        $KeyParent = [IO.Path]::GetDirectoryName($KeyPath)
        $Roots = @($HomeDir, (Resolve-Path -LiteralPath $KeyDir).Path) | ForEach-Object { $_.TrimEnd('\', '/') }
        if (-not [IO.Path]::IsPathRooted($env:AGENT_KEY_FILE) -or
                -not ($Roots | Where-Object { $_ -ieq $KeyParent })) {
            throw "remote-agent: AGENT_KEY_FILE must be a full path directly in $KeyDir or $HomeDir on Windows (or leave it unset)"
        }
        $env:AGENT_KEY_FILE = $KeyPath
    }

    # An agent already installed under this name: stop it before replacing its script.
    if ($OnWindows -and (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) -and
            (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
        Say "stopping the running task $TaskName"
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    }

    # 1. Only this user, SYSTEM and Administrators may touch the install dir
    # (it holds the script the task runs) and the key dir. Checked, not
    # assumed: the install stops here - before the download and before the
    # token is used - when that cannot be guaranteed.
    if ($OnWindows) {
        $Allowed = @($Sid, 'S-1-5-18', 'S-1-5-32-544')
        $SidType = [Security.Principal.SecurityIdentifier]
        $Link = [IO.FileAttributes]::ReparsePoint
        $AgentFiles = '^(remote_agent\.py(\.new)?|agent\.env|agent(-supervisor)?\.log(\.\d+)?)$'
        foreach ($Dir in @($HomeDir, $KeyDir)) {
            if ((Get-Item -LiteralPath $Dir -Force).Attributes -band $Link) {
                throw "remote-agent: $Dir is a link; use a real folder"
            }
            $Owner = (Get-Acl -LiteralPath $Dir).GetOwner($SidType).Value
            if ($Allowed -notcontains $Owner) {
                throw "remote-agent: $Dir belongs to another account ($Owner); remove it or choose another AGENT_HOME"
            }
            $Grants = @($Allowed | ForEach-Object { "*${_}:(OI)(CI)F" })
            Native { icacls $Dir /inheritance:r /grant:r @Grants /Q } | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "remote-agent: could not restrict access to $Dir (icacls exit $LASTEXITCODE)" }
            # Entries left for anybody else (set by hand on an existing folder) are removed, then re-checked.
            foreach ($Pass in 1, 2) {
                $Acl = Get-Acl -LiteralPath $Dir
                $Others = @($Acl.GetAccessRules($true, $true, $SidType) |
                    ForEach-Object { $_.IdentityReference.Value } |
                    Where-Object { $Allowed -notcontains $_ } | Select-Object -Unique)
                if ($Acl.AreAccessRulesProtected -and $Others.Count -eq 0) { break }
                if ($Pass -eq 2) { throw "remote-agent: could not restrict access to $Dir (still open to: $($Others -join ', '))" }
                foreach ($Other in $Others) { Native { icacls $Dir /remove "*$Other" /Q } | Out-Null }
            }
            # What was in the folder before it was locked is not trusted: only
            # plain files owned by a trusted account, and in the install dir only
            # the agent's own files (anything else could be loaded as code).
            # Each takes the folder's permissions - one by one, never following a link.
            foreach ($Item in @(Get-ChildItem -LiteralPath $Dir -Force)) {
                $ItemOwner = (Get-Acl -LiteralPath $Item.FullName).GetOwner($SidType).Value
                if ($Item.PSIsContainer -or ($Item.Attributes -band $Link) -or ($Allowed -notcontains $ItemOwner)) {
                    throw "remote-agent: $($Item.FullName) is a folder, a link or belongs to another account; remove it and run this again"
                }
                if ($Dir -eq $HomeDir -and $Item.Name -notmatch $AgentFiles) {
                    throw "remote-agent: $Dir must hold only the agent, found $($Item.Name); remove it or choose another AGENT_HOME"
                }
                Native { icacls $Item.FullName /reset /L /Q } | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "remote-agent: could not reset permissions of $($Item.FullName) (icacls exit $LASTEXITCODE)" }
            }
        }
        # The script and the settings are always written as new files.
        Remove-Item -LiteralPath $Script, "$Script.new", $EnvFile -Force -ErrorAction SilentlyContinue
    }

    # 2. The agent script, verified against the server's version header.
    Say "downloading the agent script from $Server"
    $Client = New-Object System.Net.WebClient
    $Bytes = $Client.DownloadData("$Server/agent/script")
    $Want = "$($Client.ResponseHeaders['X-Agent-Script-Version'])".Trim()
    $Hash = [Security.Cryptography.SHA256]::Create().ComputeHash($Bytes)
    $Got = (-join ($Hash | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
    if (-not $Want -or $Want -ne $Got) { throw "remote-agent: script version mismatch (header $Want, sha256 $Got)" }
    $Tmp = "$Script.new"
    [IO.File]::WriteAllBytes($Tmp, $Bytes)
    Native { & $Py -I -c "import sys; compile(open(sys.argv[1], 'rb').read(), sys.argv[1], 'exec')" $Tmp }
    if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $Tmp -Force; throw 'remote-agent: the downloaded script does not compile' }
    Move-Item -LiteralPath $Tmp -Destination $Script -Force
    Say "agent script $Got installed in $HomeDir"

    # 3. agent.env - never holds the key.
    $Lines = @("AGENT_SERVER_URL=$Server", "AGENT_NAME=$Name")
    if ($env:AGENT_EXECUTORS) { $Lines += "AGENT_EXECUTORS=$($env:AGENT_EXECUTORS)" }
    if ($env:AGENT_KEY_FILE) { $Lines += "AGENT_KEY_FILE=$($env:AGENT_KEY_FILE)" }
    [IO.File]::WriteAllText($EnvFile, (($Lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))

    # 4. Enrol: token -> key, stored by the agent. The token then leaves this session.
    Say "enrolling $Name at $Server"
    $env:AGENT_ENROLL_TOKEN = $Token
    try {
        Native { & $Py $Script --env-file $EnvFile --enroll-only }
        $EnrollExit = $LASTEXITCODE
    } finally {
        Remove-Item Env:AGENT_ENROLL_TOKEN -ErrorAction SilentlyContinue
    }
    if ($EnrollExit -ne 0) { throw 'remote-agent: enrollment failed (expired or used token? ask an admin for a new one)' }

    # 5. A scheduled task that keeps the agent running.
    $Manual = "& '$Py' '$Script' --env-file '$EnvFile'"
    if (-not $OnWindows) {
        Say 'not Windows: no scheduled task (use install.sh for a service). Run it yourself with'
        Say "  $Manual"
        Say 'done'
        return
    }
    # pythonw = no console window; the agent then supervises a hidden child.
    $Runner = Join-Path (Split-Path -Parent $Py) 'pythonw.exe'
    if (-not (Test-Path -LiteralPath $Runner)) { $Runner = $Py }
    try {
        $Action = New-ScheduledTaskAction -Execute $Runner -WorkingDirectory $HomeDir `
            -Argument ('"{0}" --env-file "{1}" --log-file "{2}"' -f $Script, $EnvFile, $LogFile)
        if ($AtStartup) {
            # S4U: runs without a stored password and without anyone logged on.
            $Trigger = New-ScheduledTaskTrigger -AtStartup
            $Principal = New-ScheduledTaskPrincipal -UserId $User -LogonType S4U -RunLevel Limited
        } else {
            $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
            $Principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
        }
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
            -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal `
            -Settings $Settings -Description "Remote agent $Name (outbound-only)" -Force | Out-Null
        Start-ScheduledTask -TaskName $TaskName
    } catch {
        Say "could not set up the scheduled task: $($_.Exception.Message)"
        Say 'The agent is installed and enrolled. Run this installer again from an elevated PowerShell'
        Say '(with a new token), or start the agent yourself with'
        Say "  $Manual"
        throw 'remote-agent: scheduled task not created'
    }
    if ($AtStartup) { $When = 'when Windows starts' } else { $When = "when $User logs on" }
    Say "scheduled task $TaskName registered and started (runs $When); log: $LogFile"
    Say "manage: Start-ScheduledTask | Stop-ScheduledTask | Get-ScheduledTaskInfo -TaskName $TaskName"
    Say "remove: Unregister-ScheduledTask -TaskName $TaskName -Confirm:`$false"

    # Optional: switch queries run through this machine's OpenSSH client (8.4 or later).
    $SshNote = $null
    if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
        $SshNote = 'no OpenSSH client on this machine'
    } else {
        $SshVersion = Native { & ssh -V 2>&1 } | Out-String
        if ($SshVersion -match 'OpenSSH\D*(\d+)\.(\d+)' -and
                ([int]$Matches[1] -lt 8 -or ([int]$Matches[1] -eq 8 -and [int]$Matches[2] -lt 4))) {
            $SshNote = "the OpenSSH client here is $($Matches[1]).$($Matches[2]), older than 8.4"
        }
    }
    if ($SshNote) {
        Say "note: ${SshNote}. The agent works (NetSight, ping); only switch queries over SSH need it."
        Say '  to add a current client, from an administrator PowerShell: winget install -e --id Microsoft.OpenSSH.Preview'
        Say '  or download it from https://github.com/PowerShell/Win32-OpenSSH/releases - then restart the task'
    }
    Say 'done'
}

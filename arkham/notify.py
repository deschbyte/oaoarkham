"""Shows a Windows pop-up when a check finds something.

Pop-ups can appear on the lock screen, and alert details come from the machine
being checked. So they only ever contain Arkham's own fixed wording, never
file names, accounts or commands.
"""

from typing import Any, Callable, Dict, List, Tuple

from .collectors.protection_status import CollectorError, run_powershell

# Windows only shows pop-ups from an app it knows, and Arkham is not installed
# as one yet, so they appear under the name Windows PowerShell.
APP_ID = (r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}"
          r"\WindowsPowerShell\v1.0\powershell.exe")


def _quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def popup_command(heading: str, body: str) -> str:
    ui = "Windows.UI.Notifications"
    return (
        f"[void][{ui}.ToastNotificationManager,{ui},ContentType=WindowsRuntime];"
        f"$x=[{ui}.ToastNotificationManager]::GetTemplateContent("
        f"[{ui}.ToastTemplateType]::ToastText02);"
        "$t=$x.GetElementsByTagName('text');"
        f"[void]$t.Item(0).AppendChild($x.CreateTextNode({_quote(heading)}));"
        f"[void]$t.Item(1).AppendChild($x.CreateTextNode({_quote(body)}));"
        f"$n=[{ui}.ToastNotificationManager]::CreateToastNotifier("
        f"{_quote(APP_ID)});"
        f"$n.Show([{ui}.ToastNotification]::new($x));"
        "Start-Sleep -Milliseconds 500;"
        # Windows cannot always say whether pop-ups are allowed.
        "$s='Unknown';try{$s=[string]$n.Setting}catch{};"
        "ConvertTo-Json -Compress -InputObject $s"
    )


def message(alerts: List[Dict[str, Any]],
            titles: Dict[str, str]) -> Tuple[str, str]:
    """One pop-up for the whole check, led by its most serious alert."""
    worst = max(alerts, key=lambda alert: alert["riskScore"])
    heading = f"Arkham: {worst['severity']} alert"
    body = titles.get(worst["ruleId"], worst["ruleId"])
    if len(alerts) > 1:
        heading = f"Arkham: {len(alerts)} alerts, worst is {worst['severity']}"
        body += f", and {len(alerts) - 1} more"
    return heading, body


def show(heading: str, body: str,
         run: Callable[[str], Any] = run_powershell) -> None:
    """Raise CollectorError if Windows refuses. Focus modes can still hide it."""
    setting = run(popup_command(heading, body))
    if setting not in ("Enabled", "Unknown"):
        raise CollectorError(f"Windows notifications are off ({setting})")

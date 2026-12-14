#Requires AutoHotkey v2.0
#SingleInstance Force

DemoPid := 0
LogPath := A_Temp "\edr_demo.log"
SetTimer(CheckDemo, 1000)

^!e::RunProcessDemo()
^!q::ExitApp

RunProcessDemo() {
    global DemoPid, LogPath
    if (DemoPid && ProcessExist(DemoPid)) {
        TrayTip("EDR demo is already running", "EDR sandbox")
        return
    }

    cmdFile := A_ScriptDir "\edr_process_demo.cmd"
    if !FileExist(cmdFile) {
        MsgBox("Missing demo command file:`n" cmdFile, "EDR sandbox", "Iconx")
        return
    }

    Run('cmd.exe /k call "' cmdFile '"', A_ScriptDir, , &DemoPid)
    FileAppend(FormatTime(A_Now, "yyyy-MM-dd HH:mm:ss")
        " launched cmd.exe pid=" DemoPid "`n", LogPath, "UTF-8")
    TrayTip("Visible CMD demo launched (PID " DemoPid "). The EDR agent records process and screen evidence.",
        "EDR sandbox")
}

CheckDemo() {
    global DemoPid, LogPath
    if (DemoPid && !ProcessExist(DemoPid)) {
        FileAppend(FormatTime(A_Now, "yyyy-MM-dd HH:mm:ss")
            " cmd.exe exited pid=" DemoPid "`n", LogPath, "UTF-8")
        DemoPid := 0
    }
}

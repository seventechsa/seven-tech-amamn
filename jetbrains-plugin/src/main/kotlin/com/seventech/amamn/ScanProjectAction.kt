package com.seventech.amamn

import com.intellij.execution.configurations.GeneralCommandLine
import com.intellij.execution.process.CapturingProcessHandler
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task

/**
 * Security-hardened JetBrains action: invokes ONLY the fixed `seven-tech-amamn` executable
 * from PATH (never reads executable commands from untrusted project workspace files).
 */
class ScanProjectAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val basePath = project.basePath ?: return

        object : Task.Backgroundable(project, "Seven Tech Amamn Security Audit", true) {
            override fun run(indicator: ProgressIndicator) {
                indicator.text = "Running seven-tech-amamn scan..."
                val cmd = GeneralCommandLine(
                    "seven-tech-amamn", "scan",
                    "--path", basePath,
                    "--offline",
                    "--skip-git",
                    "--format", "json"
                )
                val out = CapturingProcessHandler(cmd).runProcess(60_000)
                val type = if (out.exitCode == 0) NotificationType.INFORMATION else NotificationType.WARNING
                val msg = if (out.exitCode == 0) {
                    "Seven Tech Amamn audit completed cleanly."
                } else {
                    "Seven Tech Amamn audit finished with findings (exit ${out.exitCode})."
                }
                NotificationGroupManager.getInstance()
                    .getNotificationGroup("Seven Tech Amamn")
                    .createNotification("Seven Tech Amamn", msg, type)
                    .notify(project)
            }
        }.queue()
    }
}

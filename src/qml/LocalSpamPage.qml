// SPDX-License-Identifier: LGPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import Mailove.Core

QQC2.ScrollView {
    id: page
    Layout.fillWidth: true
    Layout.fillHeight: true
    Layout.preferredWidth: 0
    clip: true
    contentWidth: availableWidth
    property var info: ({})
    property var stats: ({})
    property var installed: ({})
    property var selectedEngines: []
    property var sensitivities: ({})
    readonly property bool missingSelected: selectedEngines.some(id => installed[id] !== true)
    readonly property bool savedAvailable: Array.from(info.engines || []).some(id => installed[id] === true)
    function selectEngine(id, checked) {
        const next = selectedEngines.filter(value => value !== id)
        if (checked) next.push(id)
        selectedEngines = engines.map(e => e.value).filter(value => next.indexOf(value) >= 0)
        changed()
    }
    function changeIntensity(id, value) {
        const next = Object.assign({}, sensitivities)
        next[id] = Math.round(value)
        sensitivities = next
        changed()
    }
    property var folders: []
    property bool loading: false
    property bool dirty: false
    property bool usable: info.usable === true && !Demo.on
    property var engines: [
        {label: "SpamAssassin + Bayes", value: "spamassassin"},
        {label: "Bogofilter", value: "bogofilter"}
    ]
    function refreshStatus() {
        info = Mail.localSpamSettings(account.currentIndex)
        stats = Mail.localSpamStatistics(account.currentIndex)
        installed = Mail.localSpamAvailability()
    }
    function reload() {
        loading = true
        refreshStatus()
        folders = Mail.localSpamFolders(account.currentIndex)
        enabledBox.checked = info.enabled === true
        selectedEngines = Array.from(info.engines || [])
        sensitivities = Object.assign({}, info.intensities || {})
        combination.currentIndex = Math.max(0, combination.indexOfValue(info.combination || "any"))
        quorumCount.value = Math.max(1, Math.min(selectedEngines.length || 1, info.quorum || 1))
        folder.currentIndex = folders.indexOf(info.folder || "")
        autoMove.checked = info.autoMove !== false
        learn.checked = info.learn !== false
        retention.checked = (info.retention || 0) > 0
        days.value = retention.checked ? info.retention : 30
        trainingFolder.currentIndex = folder.currentIndex
        dirty = false
        loading = false
    }
    function changed() { if (!loading) dirty = true }
    function save() {
        if (Mail.saveLocalSpamSettings(account.currentIndex, {
            enabled: enabledBox.checked, engines: selectedEngines,
            intensities: sensitivities, combination: combination.currentValue,
            quorum: quorumCount.value,
            folder: folder.currentIndex >= 0 ? folder.currentText : "",
            autoMove: autoMove.checked,
            learn: learn.checked, retention: retention.checked ? days.value : 0
        })) reload()
        else refreshStatus()
    }
    Component.onCompleted: {
        account.currentIndex = Mail.currentAccount
        reload()
    }
    Connections {
        target: Mail
        function onLocalSpamChanged() { page.refreshStatus() }
        function onAccountsChanged() { page.reload() }
        function onCachedFoldersChanged() {
            // Do not discard unsaved choices during a background poll.
            if (!page.dirty) {
                const selected = folder.currentText
                const train = trainingFolder.currentText
                page.folders = Mail.localSpamFolders(account.currentIndex)
                folder.currentIndex = page.folders.indexOf(selected || page.info.folder || "")
                trainingFolder.currentIndex = page.folders.indexOf(train)
            }
        }
    }
    ColumnLayout {
        width: Math.max(0, page.availableWidth - Kirigami.Units.largeSpacing * 2)
        x: Kirigami.Units.largeSpacing
        spacing: Kirigami.Units.smallSpacing
        QQC2.Label { text: "Spam filtering"; font.bold: true; Layout.fillWidth: true }
        QQC2.Label { text: "Mail account" }
        QQC2.ComboBox {
            id: account
            Layout.fillWidth: true
            model: Demo.on ? [] : Mail.accountNames
            onActivated: page.reload()
        }
        QQC2.Label {
            visible: !page.usable
            Layout.fillWidth: true
            text: "Select a server mail account. Local archives and demo mode are not filtered."
            wrapMode: Text.Wrap
        }
        ColumnLayout {
            Layout.fillWidth: true
            enabled: page.usable && page.info.training !== true
            visible: page.usable
            QQC2.CheckBox {
                id: enabledBox
                text: "Enable external spam filtering"
                onToggled: page.changed()
            }
            QQC2.Label {
                Layout.fillWidth: true
                text: "External filtering replaces the built-in spam decisions for this account. A missing or failed filter leaves incoming mail in place."
                wrapMode: Text.Wrap
            }
            QQC2.Label { text: "Filter engines"; font.bold: true }
            Repeater {
                model: page.engines
                delegate: ColumnLayout {
                    id: engineOptions
                    required property var modelData
                    readonly property string engineId: modelData.value
                    readonly property bool installed: page.installed[engineId] === true
                    Layout.fillWidth: true
                    QQC2.CheckBox {
                        text: engineOptions.modelData.label + (engineOptions.installed ? "" : " (not installed)")
                        enabled: enabledBox.checked && engineOptions.installed
                        checked: page.selectedEngines.indexOf(engineOptions.engineId) >= 0
                        onToggled: page.selectEngine(engineOptions.engineId, checked)
                    }
                    ColumnLayout {
                        Layout.fillWidth: true
                        Layout.leftMargin: Kirigami.Units.gridUnit
                        visible: page.selectedEngines.indexOf(engineOptions.engineId) >= 0
                        enabled: enabledBox.checked && engineOptions.installed
                        RowLayout {
                            Layout.fillWidth: true
                            QQC2.Label { text: "Aggressiveness"; Layout.fillWidth: true }
                            QQC2.Label { text: Math.round(engineIntensity.value) + "%" }
                        }
                        QQC2.Slider {
                            id: engineIntensity
                            Layout.fillWidth: true
                            from: 0; to: 100; stepSize: 1
                            value: page.sensitivities[engineOptions.engineId] === undefined
                                   ? 50 : page.sensitivities[engineOptions.engineId]
                            onMoved: page.changeIntensity(engineOptions.engineId, value)
                        }
                        RowLayout {
                            Layout.fillWidth: true
                            QQC2.Label { text: "Conservative"; Layout.fillWidth: true }
                            QQC2.Label { text: "Aggressive" }
                        }
                        QQC2.Label {
                            readonly property real t: engineIntensity.value / 100
                            Layout.fillWidth: true
                            text: engineOptions.engineId === "bogofilter"
                                  ? "Spam cutoff: " + (t <= 0.5 ? 0.999 - 0.018*t : 0.99 - 0.88*(t-0.5)).toFixed(3)
                                  : "Required score: " + (t <= 0.5 ? 10 - 10*t : 5 - 8*(t-0.5)).toFixed(1)
                            wrapMode: Text.Wrap
                        }
                    }
                }
            }
            QQC2.Button {
                visible: page.missingSelected
                enabled: enabledBox.checked
                text: "Remove unavailable filters from selection"
                onClicked: {
                    page.selectedEngines = page.selectedEngines.filter(id => page.installed[id] === true)
                    page.changed()
                }
            }
            QQC2.Label { text: "Combine filter verdicts"; font.bold: true }
            QQC2.ComboBox {
                id: combination
                Layout.fillWidth: true
                enabled: enabledBox.checked && page.selectedEngines.length > 0
                textRole: "label"
                valueRole: "value"
                model: [
                    {label: "Any (one positive result)", value: "any"},
                    {label: "Quorum (minimum positive results)", value: "quorum"},
                    {label: "All (every filter must agree)", value: "all"}
                ]
                onActivated: page.changed()
            }
            RowLayout {
                Layout.fillWidth: true
                visible: combination.currentValue === "quorum"
                enabled: combination.enabled
                QQC2.Label { text: "Required positive results"; Layout.fillWidth: true; wrapMode: Text.Wrap }
                QQC2.SpinBox {
                    id: quorumCount
                    from: 1
                    to: Math.max(1, page.selectedEngines.length)
                    editable: true
                    onValueModified: page.changed()
                }
                QQC2.Label { text: "of " + page.selectedEngines.length }
            }
            QQC2.Label {
                Layout.fillWidth: true
                text: (combination.currentValue === "all"
                      ? "Every enabled filter must classify the message as spam."
                      : combination.currentValue === "quorum"
                        ? "At least " + quorumCount.value + " enabled filter(s) must classify the message as spam."
                        : "A spam verdict from any enabled filter is sufficient.")
                      + " Any filter error or earlier manual rescue leaves mail in place."
                wrapMode: Text.Wrap
            }
            QQC2.Label { text: "Spam folder" }
            QQC2.ComboBox {
                id: folder
                Layout.fillWidth: true
                enabled: enabledBox.checked
                model: page.folders
                currentIndex: -1
                displayText: currentIndex < 0 ? "Select an existing spam folder" : currentText
                onActivated: page.changed()
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: "Choose a dedicated folder from the selected account. No folder is created or guessed."
            }
            QQC2.CheckBox { id: autoMove; enabled: enabledBox.checked; text: "Move detected spam automatically"; onToggled: page.changed() }
            QQC2.CheckBox { id: learn; enabled: enabledBox.checked; text: "Learn from manual spam markings and moves"; onToggled: page.changed() }
            QQC2.CheckBox {
                id: retention
                enabled: enabledBox.checked
                text: "Move old spam to Trash automatically"
                onToggled: page.changed()
            }
            RowLayout {
                Layout.fillWidth: true
                visible: retention.checked
                QQC2.Label { text: "Older than (days)"; Layout.fillWidth: true }
                QQC2.SpinBox { id: days; from: 1; to: 3650; value: 30; editable: true; onValueModified: page.changed() }
            }
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: "Native automatic spam deletion is disabled while external filtering is enabled. Optional retention moves mail only to Trash, never permanently deletes it."
            }
            RowLayout {
                Layout.fillWidth: true
                QQC2.Button {
                    text: "Save settings"
                    highlighted: true
                    enabled: page.dirty && (!enabledBox.checked
                        || (folder.currentIndex >= 0 && page.selectedEngines.length > 0))
                    onClicked: page.save()
                }
                QQC2.Button { text: "Reload"; onClicked: page.reload() }
                Item { Layout.fillWidth: true }
            }
        }
        Kirigami.Separator { Layout.fillWidth: true }
        QQC2.Label { text: "Debug logging"; font.bold: true; Layout.fillWidth: true; visible: page.usable }
        QQC2.CheckBox {
            id: debugLogging
            visible: page.usable
            text: "Enable spam filter debug log for this account"
            checked: page.info.debugLogging === true
            onToggled: {
                Mail.setLocalSpamDebugLogging(account.currentIndex, checked)
                page.refreshStatus()
                // Restore the binding even if saving the preference failed.
                checked = Qt.binding(() => page.info.debugLogging === true)
            }
        }
        QQC2.Label {
            Layout.fillWidth: true
            visible: page.usable
            text: "Takes effect immediately, even during a scan. Records scores, votes, learning, skipped messages and move results, but no message content, addresses or external process output. Two private files of up to 1 MiB each; disabling stops new entries without deleting existing logs."
            wrapMode: Text.Wrap
        }
        QQC2.TextField {
            Layout.fillWidth: true
            visible: page.usable && !!page.info.debugLogPath
            text: page.info.debugLogPath || ""
            readOnly: true
            selectByMouse: true
            QQC2.ToolTip.visible: hovered
            QQC2.ToolTip.text: "Select and copy the path. The previous log has the suffix .1."
        }
        Kirigami.Separator { Layout.fillWidth: true; visible: page.usable }
        QQC2.Label { text: "Training"; font.bold: true; Layout.fillWidth: true }
        QQC2.Label {
            Layout.fillWidth: true
            text: "Each account and engine has an independent training database. Only explicit user decisions are learned. Initial training uses up to 500 complete cached messages from a chosen folder; uncached or detached-attachment messages are skipped."
            wrapMode: Text.Wrap
        }
        Repeater {
            model: page.engines.filter(e => Array.from(page.info.engines || []).indexOf(e.value) >= 0)
            delegate: QQC2.Label {
                required property var modelData
                readonly property var counts: page.stats[modelData.value] || ({})
                Layout.fillWidth: true
                text: counts.available === false ? modelData.label + ": training ledger unavailable; restore matching data"
                    : modelData.label + ": learned spam " + (counts.spam || 0)
                    + " | learned ham " + (counts.ham || 0)
                    + ((counts.uncertain || 0) > 0 ? " | interrupted " + counts.uncertain : "")
                    + (modelData.value === "spamassassin" && ((counts.spam || 0) < 200 || (counts.ham || 0) < 200)
                       ? " | Bayes normally needs 200 spam and 200 ham messages" : "")
                    + (modelData.value === "bogofilter" && (!(counts.spam > 0) || !(counts.ham > 0))
                       ? " | train both spam and ham" : "")
                wrapMode: Text.Wrap
            }
        }
        QQC2.ComboBox {
            id: trainingFolder
            Layout.fillWidth: true
            model: page.folders
            currentIndex: -1
            displayText: currentIndex < 0 ? "Choose a training folder" : currentText
            enabled: page.usable && page.info.enabled && page.info.learn && !page.info.training
                     && !page.info.scanningFolder && !page.dirty
        }
        Flow {
            Layout.fillWidth: true
            spacing: Kirigami.Units.smallSpacing
            QQC2.Button {
                text: "Train as spam"
                enabled: trainingFolder.enabled && trainingFolder.currentIndex >= 0
                         && page.savedAvailable
                onClicked: { confirmTraining.spam = true; confirmTraining.open() }
            }
            QQC2.Button {
                text: "Train as legitimate mail"
                enabled: trainingFolder.enabled && trainingFolder.currentIndex >= 0
                         && page.savedAvailable
                onClicked: { confirmTraining.spam = false; confirmTraining.open() }
            }
        }
        QQC2.BusyIndicator { running: page.info.training === true || !!page.info.scanningFolder; visible: running }
        QQC2.Label {
            Layout.fillWidth: true
            text: page.info.status || ""
            visible: text !== "" && text !== page.info.lastScan
            wrapMode: Text.Wrap
            textFormat: Text.PlainText
        }
        Kirigami.Separator { Layout.fillWidth: true; visible: !!page.info.lastScan }
        QQC2.Label {
            Layout.fillWidth: true
            text: "Last manual spam scan"
            font.bold: true
            visible: !!page.info.lastScan
        }
        QQC2.TextArea {
            Layout.fillWidth: true
            visible: !!page.info.lastScan
            text: page.info.lastScan || ""
            readOnly: true
            selectByMouse: true
            wrapMode: TextEdit.Wrap
            textFormat: TextEdit.PlainText
        }
    }
    QQC2.Dialog {
        id: confirmTraining
        property bool spam: false
        property int chosenAccount: -1
        property string chosenFolder: ""
        onAboutToShow: { chosenAccount = account.currentIndex; chosenFolder = trainingFolder.currentText }
        title: spam ? "Train folder as spam?" : "Train folder as legitimate mail?"
        parent: QQC2.Overlay.overlay
        anchors.centerIn: QQC2.Overlay.overlay
        width: Math.min(page.width, Kirigami.Units.gridUnit * 24)
        modal: true
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        contentItem: QQC2.Label {
            text: "Only proceed if the messages in this folder are correctly classified. Training changes the local database, not the server."
            wrapMode: Text.Wrap
        }
        onAccepted: if (chosenAccount === account.currentIndex && chosenFolder === trainingFolder.currentText && !page.dirty)
                        Mail.trainLocalSpamFolder(chosenAccount, chosenFolder, spam)
    }
}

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
    property var accuracy: ({})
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
    property string loadedAccountKey: ""
    property string saveNotice: ""
    readonly property bool canSave: usable && !loading && dirty && info.training !== true
        && (!enabledBox.checked || (folder.currentIndex >= 0 && selectedEngines.length > 0))
    readonly property string saveMessage: saveNotice || (dirty
        ? (info.training === true ? "Unsaved changes. Wait for training to finish."
            : canSave ? "Unsaved spam settings" : "Unsaved changes. Select an existing spam folder and at least one filter.")
        : (usable ? "Saved settings | TxRep " + (info.txrep === true ? "ON (" + info.txrepFactor + "%)" : "OFF") : ""))
    function selectedAccountKey() {
        return account.currentIndex >= 0 ? Mail.notificationAccountKey(account.currentIndex) : ""
    }
    function handleAccountsChanged() {
        // The account list can be replaced or reordered. Keep the edit attached
        // to the same stored account, not to whichever account now has its index.
        if (loadedAccountKey !== "") {
            for (let i = 0; i < Mail.accountNames.length; ++i) {
                if (Mail.notificationAccountKey(i) !== loadedAccountKey) continue
                account.currentIndex = i
                if (dirty) refreshStatus()
                else reload()
                return
            }
        }
        const lostDraft = dirty
        account.currentIndex = Mail.currentAccount
        reload()
        if (lostDraft) saveNotice = "The selected account no longer exists; its unsaved settings were discarded."
    }
    property bool usable: info.usable === true && !Demo.on
    property var engines: [
        {label: "SpamAssassin + Bayes", value: "spamassassin"},
        {label: "Bogofilter", value: "bogofilter"}
    ]
    function refreshStatus() {
        if (selectedAccountKey() !== loadedAccountKey) return
        info = Mail.localSpamSettings(account.currentIndex)
        stats = Mail.localSpamStatistics(account.currentIndex)
        installed = Mail.localSpamAvailability()
    }
    function reload() {
        loading = true
        loadedAccountKey = selectedAccountKey()
        saveNotice = ""
        refreshStatus()
        accuracy = Mail.localSpamAccuracy(account.currentIndex)
        compiledRules.checked = info.compiledRules !== false
        batchSize.value = info.batchSize || 50
        batchMiB.value = info.batchMiB || 32
        txrepEnabled.checked = info.txrep === true
        txrepFactor.value = info.txrepFactor === undefined ? 25 : info.txrepFactor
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
    function changed() {
        if (!loading) {
            dirty = true
            saveNotice = ""
        }
    }
    function save() {
        if (!canSave) return false
        if (loadedAccountKey === "" || selectedAccountKey() !== loadedAccountKey) {
            saveNotice = "Account selection changed. Settings not saved; select the original account again."
            return false
        }
        const requestedTxrep = txrepEnabled.checked
        const requestedFactor = txrepFactor.value
        if (Mail.saveLocalSpamSettings(account.currentIndex, {
            enabled: enabledBox.checked, engines: selectedEngines,
            intensities: sensitivities, combination: combination.currentValue,
            quorum: quorumCount.value,
            folder: folder.currentIndex >= 0 ? folder.currentText : "",
            autoMove: autoMove.checked,
            learn: learn.checked, retention: retention.checked ? days.value : 0,
            compiledRules: compiledRules.checked, batchSize: batchSize.value, batchMiB: batchMiB.value,
            txrep: requestedTxrep, txrepFactor: requestedFactor
        })) {
            // Do not clear the edit unless the backend returns the requested
            // persistent values. A successful-looking checkbox is not enough.
            refreshStatus()
            if (info.txrep !== requestedTxrep || Number(info.txrepFactor) !== requestedFactor) {
                saveNotice = "Settings not verified: TxRep readback differs. Your changes are still unsaved."
                return false
            }
            reload()
            saveNotice = "Settings saved | TxRep " + (info.txrep ? "ON (" + info.txrepFactor + "%)" : "OFF")
            return true
        }
        refreshStatus()
        saveNotice = "Settings not saved: " + (info.status || "account unavailable or configuration rejected")
        return false
    }
    Component.onCompleted: {
        account.currentIndex = Mail.currentAccount
        reload()
    }
    Connections {
        target: Mail
        function onLocalSpamChanged() { page.refreshStatus() }
        function onConnectedChanged() { page.refreshStatus() }
        function onAccountChanged() { page.refreshStatus() }
        function onReclaimingChanged() { page.refreshStatus() }
        function onAccountsChanged() { Qt.callLater(page.handleAccountsChanged) }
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
            enabled: !page.dirty
            onActivated: page.reload()
            QQC2.ToolTip.visible: hovered && page.dirty
            QQC2.ToolTip.text: "Save settings or Reload before selecting another account."
        }
        QQC2.Label {
            visible: !page.usable
            Layout.fillWidth: true
            text: "Select a server mail account. Local archives and demo mode are not filtered."
            wrapMode: Text.Wrap
        }
        QQC2.Label {
            Layout.fillWidth: true
            visible: page.usable && (page.info.scanQueues || []).length > 0
            text: "One scan per folder. Higher priority runs first after the current scan. Pause a running scan before discarding it. After restart, open the source folder and resume explicitly with the original settings."
            wrapMode: Text.Wrap
        }
        Repeater {
            model: (page.info.scanQueues || []).length
            QQC2.GroupBox {
                id: card
                required property int index
                readonly property var job: (page.info.scanQueues || [])[index] || ({})
                title: "Saved spam scan"
                Layout.fillWidth: true
                visible: page.usable && !!card.job.jobId
                ColumnLayout {
                    anchors.fill: parent
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: (card.job.folder || "") + " | "
                            + (card.job.cachedOnly ? "Stored-score recalculation"
                                : card.job.selected ? "Selected messages"
                                : card.job.unreadOnly ? "Unread messages" : "Whole folder")
                        wrapMode: Text.Wrap
                        textFormat: Text.PlainText
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: card.job.running ? (card.job.pausing ? "Pausing after current batch" : "Running")
                            : card.job.invalidated ? "Invalidated — cannot resume"
                            : card.job.preparing ? "Preparing message list…"
                            : card.job.waiting ? "Queued"
                            : (card.job.pending || 0) > 0 ? "Paused — progress retained"
                            : (card.job.failed || 0) > 0 ? "Finished with failures — retry available" : "Finished"
                        font.bold: true
                    }
                    QQC2.ProgressBar {
                        Layout.fillWidth: true
                        from: 0
                        to: Math.max(1, card.job.total || 0)
                        value: card.job.processed || 0
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: (card.job.processed || 0) + "/" + (card.job.total || 0) + " processed"
                            + " | pending " + (card.job.pending || 0) + " | failed " + (card.job.failed || 0)
                            + " | skipped " + (card.job.skipped || 0)
                        wrapMode: Text.Wrap
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: "Spam " + (card.job.spam || 0) + " | ham " + (card.job.ham || 0)
                            + " | unsure " + (card.job.unsure || 0) + " | moves queued " + (card.job.moves || 0)
                        wrapMode: Text.Wrap
                    }
                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: !card.job.running && !!card.job.blocked
                        text: card.job.blocked || ""
                        wrapMode: Text.Wrap
                        textFormat: Text.PlainText
                    }
                    RowLayout {
                        visible: !card.job.invalidated && (card.job.waiting || card.job.pending > 0)
                        QQC2.Label { text: "Priority" }
                        QQC2.ComboBox {
                            model: ["Low", "Normal", "High"]
                            currentIndex: Number(card.job.priority) + 1
                            enabled: !card.job.running
                            onActivated: function(index) { Mail.prioritizeSpamJob(account.currentIndex, card.job.jobId, index - 1) }
                        }
                    }
                    Flow {
                        Layout.fillWidth: true
                        spacing: Kirigami.Units.smallSpacing
                        QQC2.Button {
                            text: "Pause"
                            enabled: (card.job.running || card.job.waiting) && !card.job.pausing
                            onClicked: Mail.pauseLocalSpamQueue(account.currentIndex, card.job.jobId)
                        }
                        QQC2.Button {
                            text: "Resume"
                            enabled: !page.dirty && card.job.canResume === true && (card.job.pending || 0) > 0
                            onClicked: Mail.resumeLocalSpamQueue(account.currentIndex, false, card.job.jobId)
                        }
                        QQC2.Button {
                            text: "Retry failures"
                            enabled: !page.dirty && card.job.canResume === true && (card.job.failed || 0) > 0
                            onClicked: Mail.resumeLocalSpamQueue(account.currentIndex, true, card.job.jobId)
                        }
                        QQC2.Button {
                            text: "Discard scan"
                            enabled: !card.job.running && !!card.job.jobId
                            onClicked: {
                                discardScan.chosenAccount = account.currentIndex
                                discardScan.jobId = card.job.jobId
                                discardScan.open()
                            }
                        }
                    }
                }
            }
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
                    required property int index
                readonly property var job: (page.info.scanQueues || [])[index] || ({})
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
            ColumnLayout {
                Layout.fillWidth: true
                visible: page.selectedEngines.indexOf("spamassassin") >= 0
                enabled: enabledBox.checked
                QQC2.Label { text: "SpamAssassin performance"; font.bold: true }
                QQC2.CheckBox {
                    id: compiledRules
                    text: "Use available compiled XS rules"
                    checked: true
                    onToggled: page.changed()
                }
                RowLayout {
                    Layout.fillWidth: true
                    QQC2.Label { text: "Maximum messages per batch"; Layout.fillWidth: true; wrapMode: Text.Wrap }
                    QQC2.SpinBox { id: batchSize; from: 1; to: 64; value: 50; editable: true; onValueModified: page.changed() }
                }
                RowLayout {
                    Layout.fillWidth: true
                    QQC2.Label { text: "Maximum MIME data per batch (MiB)"; Layout.fillWidth: true; wrapMode: Text.Wrap }
                    QQC2.SpinBox { id: batchMiB; from: 10; to: 64; value: 32; editable: true; onValueModified: page.changed() }
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    text: "SQLite models can scan complete cached messages in one process during manual folder scans. A batch size of 1 disables batching. The shared queue also limits batch size; uncached mail and legacy models use the individual path. No persistent daemon is started."
                }
            }
            ColumnLayout {
                Layout.fillWidth: true
                visible: page.selectedEngines.indexOf("spamassassin") >= 0
                enabled: enabledBox.checked
                QQC2.Label { text: "SpamAssassin local reputation (TxRep, experimental)"; font.bold: true; Layout.fillWidth: true; wrapMode: Text.Wrap }
                QQC2.CheckBox {
                    id: txrepEnabled
                    text: "Use local SQLite sender reputation"
                    onToggled: page.changed()
                }
                RowLayout {
                    Layout.fillWidth: true
                    enabled: txrepEnabled.checked
                    QQC2.Label { text: "Reputation factor (%)"; Layout.fillWidth: true; wrapMode: Text.Wrap }
                    QQC2.SpinBox { id: txrepFactor; from: 0; to: 100; value: 25; editable: true; onValueModified: page.changed() }
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    text: "Requires a native SQLite SpamAssassin model. Reputation is account-local, with no global store or outbound welcomelist. Repeated scans do not add another observation of the same complete message. Manual training records one reversible reputation label per complete message (SPAM +20, HAM -20), separately from native observations. Repeating the same label does not increase reputation. Changing the label corrects its existing contribution even when reputation scoring is temporarily off; no new reputation labels are created while off. Reputation scores are historical and require a new scan, not cached-score recalculation. A factor of 0 collects observations without applying a score adjustment."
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
        QQC2.Label { text: "Filter accuracy"; font.bold: true; Layout.fillWidth: true; visible: page.usable }
        QQC2.Label {
            Layout.fillWidth: true
            visible: page.usable
            wrapMode: Text.Wrap
            text: "All-time evaluation on individually confirmed messages with a recorded prediction before known training. Unsure and errors count as not correct; unlabelled mail is not included. Bulk training labels are excluded until individually confirmed."
        }
        RowLayout {
            Layout.fillWidth: true
            visible: page.usable
            QQC2.Label {
                Layout.fillWidth: true
                wrapMode: Text.Wrap
                text: page.accuracy.available === false ? "Evaluation unavailable" :
                      "Confirmed: " + (page.accuracy.confirmed || 0) + " | Folder-training only: " + (page.accuracy.folderTraining || 0)
            }
            QQC2.Button {
                text: "Refresh statistics"
                onClicked: page.accuracy = Mail.localSpamAccuracy(account.currentIndex)
            }
        }
        Repeater {
            model: page.engines.concat([{label: "Combined (original policies)", value: "@combined"}])
            delegate: QQC2.Label {
                required property int index
                readonly property var job: (page.info.scanQueues || [])[index] || ({})
                readonly property var row: (page.accuracy.engines || ({}))[modelData.value] || ({})
                function pct(value) { return value === undefined || value === null ? "n/a" : Number(value).toFixed(1) + "%" }
                Layout.fillWidth: true
                visible: page.usable
                wrapMode: Text.Wrap
                text: modelData.label + (row.samples > 0
                    ? ": " + pct(row.accuracy) + " correct (" + row.samples + " samples)"
                    + " | Spam caught " + pct(row.recall) + " | False positives " + pct(row.falsePositiveRate)
                    + " | Missed spam " + pct(row.missedSpamRate) + " | Unsure " + pct(row.unsureRate) + " | Errors " + pct(row.errorRate)
                    : ": no independent confirmed predictions yet")
            }
        }
        QQC2.Label {
            text: "SpamAssassin with / without TxRep (confirmed samples)"
            font.bold: true
            visible: page.usable
            Layout.fillWidth: true
            wrapMode: Text.Wrap
        }
        Repeater {
            model: ["off", "on"]
            delegate: QQC2.Label {
                required property string modelData
                readonly property var row: (page.accuracy.txrep || ({}))[modelData] || ({})
                function pct(value) { return value === undefined || value === null ? "n/a" : Number(value).toFixed(1) + "%" }
                Layout.fillWidth: true
                visible: page.usable
                wrapMode: Text.Wrap
                text: "TxRep " + modelData.toUpperCase() + (row.samples > 0
                    ? ": " + pct(row.accuracy) + " correct (" + row.samples + " samples) | Spam caught "
                      + pct(row.recall) + " | False positives " + pct(row.falsePositiveRate)
                      + (modelData === "on" ? " | Adjusted " + row.adjusted + "/" + row.samples
                         + " | Mean score adjustment " + Number(row.meanDelta).toFixed(3) : "")
                    : ": no independent confirmed predictions yet")
            }
        }
        QQC2.Label {
            Layout.fillWidth: true
            wrapMode: Text.Wrap
            visible: page.usable
            text: "These are different confirmed samples, not a paired A/B comparison. They do not prove that TxRep improved accuracy."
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
                required property int index
                readonly property var job: (page.info.scanQueues || [])[index] || ({})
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
        id: discardScan
        property int chosenAccount: -1
        property string jobId: ""
        title: "Discard saved spam scan?"
        anchors.centerIn: QQC2.Overlay.overlay
        width: Math.min(page.width, Kirigami.Units.gridUnit * 24)
        modal: true
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        contentItem: QQC2.Label {
            text: "Remove the saved scan and its pending items? Completed scores, learning and queued mail moves will remain."
            wrapMode: Text.Wrap
        }
        onAccepted: Mail.discardLocalSpamQueue(chosenAccount, jobId)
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

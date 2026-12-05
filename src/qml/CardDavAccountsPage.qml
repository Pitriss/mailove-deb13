// SPDX-License-Identifier: LGPL-3.0-or-later
import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import Mailove.Core

RowLayout {
    id: page
    spacing: Kirigami.Units.largeSpacing
    property string selectedId: ""
    readonly property var selected: accountById(selectedId, CardDAV.accounts)
    readonly property bool editable: !CardDAV.busy && !Credentials.migrating && !Demo.on

    function accountById(id, accounts) {
        for (let i = 0; i < accounts.length; ++i)
            if (accounts[i].id === id) return accounts[i]
        return null
    }
    function selectAccount(id) {
        selectedId = id
        const a = accountById(id, CardDAV.accounts)
        nameField.text = a ? a.name : ""
        urlField.text = a ? a.url : ""
        userField.text = a ? a.user : ""
        passwordField.text = ""
        enabledBox.checked = a ? a.enabled : true
        httpBox.checked = a ? a.allowHttp : false
    }
    function beginNewAccount() {
        // The empty ID is already the draft. Do not erase typed fields when
        // the user clicks New account again or selects its draft row.
        if (selectedId !== "")
            selectAccount("")
        formScroll.contentItem.contentY = 0
        nameField.forceActiveFocus()
    }
    Component.onCompleted: selectAccount(CardDAV.accounts.length ? CardDAV.accounts[0].id : "")
    Connections {
        target: CardDAV
        function onAccountSaved(id) { page.selectAccount(id) }
    }
    Connections {
        target: Demo
        function onChanged() { passwordField.text = "" }
    }

    ColumnLayout {
        // Same non-stretching account column as Settings > Accounts.
        // Otherwise this nested layout defaults to filling the available
        // width while the form has a preferred width of zero.
        Layout.fillWidth: false
        Layout.minimumWidth: 0
        Layout.preferredWidth: Kirigami.Units.gridUnit * 11
        Layout.maximumWidth: Kirigami.Units.gridUnit * 11
        Layout.fillHeight: true
        spacing: Kirigami.Units.smallSpacing
        QQC2.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            ListView {
                id: accountList
                enabled: page.editable
                model: Demo.on ? [] : page.selectedId === ""
                       ? CardDAV.accounts.concat([{id: "", name: "", enabled: true}])
                       : CardDAV.accounts
                delegate: QQC2.ItemDelegate {
                    required property var modelData
                    readonly property bool isDraft: modelData.id === ""
                    width: accountList.width
                    text: isDraft ? (nameField.text.trim() || userField.text.trim() || "New account")
                                  : modelData.name + (modelData.enabled ? "" : " (disabled)")
                    font.italic: isDraft
                    highlighted: page.selectedId === modelData.id
                    readonly property var resolvedThemeIcon: ThemeIcons.visibleIcon(isDraft ? "list-add" : "x-office-address-book",
                        Kirigami.Units.iconSizes.smallMedium,
                        (highlighted || down) ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.textColor,
                        (highlighted || down) ? Kirigami.Theme.highlightColor : Kirigami.Theme.backgroundColor)
                    icon.name: resolvedThemeIcon.name
                    icon.source: resolvedThemeIcon.source
                    onClicked: {
                        if (isDraft) page.beginNewAccount()
                        else page.selectAccount(modelData.id)
                    }
                }
            }
        }
        QQC2.Button {
            Layout.fillWidth: true
            text: "New account"
            enabled: page.editable
            highlighted: page.selectedId === ""
            onClicked: page.beginNewAccount()
        }
        QQC2.Button {
            Layout.fillWidth: true
            text: "Remove"
            enabled: page.editable && page.selected !== null
            onClicked: removeDialog.open()
        }
        QQC2.Button {
            Layout.fillWidth: true
            text: "Sync all"
            enabled: page.editable && CardDAV.accounts.length > 0
            onClicked: CardDAV.syncAll()
        }
    }
    Kirigami.Separator { Layout.fillHeight: true }
    QQC2.ScrollView {
        id: formScroll
        Layout.fillWidth: true
        Layout.minimumWidth: 0
        Layout.preferredWidth: 0
        Layout.fillHeight: true
        clip: true
        contentWidth: availableWidth
        ColumnLayout {
            x: Kirigami.Units.largeSpacing
            width: Math.max(0, formScroll.availableWidth - 2 * Kirigami.Units.largeSpacing)
            spacing: Kirigami.Units.smallSpacing
            QQC2.Label {
                text: Demo.on ? "CardDAV Accounts"
                      : page.selectedId === "" ? "New CardDAV account"
                      : "CardDAV account: " + (page.selected ? page.selected.name : "")
                wrapMode: Text.Wrap
                font.bold: true
                Layout.fillWidth: true
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: Demo.on
                text: "CardDAV account details are hidden in demo mode."
                wrapMode: Text.WordWrap
            }
            ColumnLayout {
                Layout.fillWidth: true
                visible: !Demo.on
                enabled: page.editable
                QQC2.Label { text: "Account name" }
                QQC2.TextField {
                    id: nameField
                    Layout.fillWidth: true
                    placeholderText: "Personal contacts"
                }
                QQC2.Label { text: "Server or address book URL" }
                QQC2.TextField {
                    id: urlField
                    Layout.fillWidth: true
                    placeholderText: "https://dav.example.org/dav.php/"
                    inputMethodHints: Qt.ImhUrlCharactersOnly
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    text: "Enter the server URL for discovery, a DAV principal, or the full address book URL. All discovered books on the same origin are synchronized."
                    wrapMode: Text.WordWrap
                }
                QQC2.Label { text: "Username" }
                QQC2.TextField {
                    id: userField
                    Layout.fillWidth: true
                    inputMethodHints: Qt.ImhNoPredictiveText | Qt.ImhNoAutoUppercase
                }
                QQC2.Label { text: "Password" }
                QQC2.TextField {
                    id: passwordField
                    Layout.fillWidth: true
                    echoMode: TextInput.Password
                    placeholderText: page.selectedId === "" ? "Password or app password" : "Leave empty to keep the saved password"
                    inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    text: "Passwords are stored using the selected credential backend: "
                          + (Credentials.backend === "keepassxc" ? "KeePassXC" : "System wallet (QtKeychain)") + "."
                    wrapMode: Text.WordWrap
                }
                QQC2.CheckBox {
                    id: enabledBox
                    text: "Enable synchronization and recipient suggestions"
                }
                QQC2.CheckBox {
                    id: httpBox
                    text: "Allow unencrypted HTTP (not recommended)"
                }
                QQC2.Label {
                    Layout.fillWidth: true
                    visible: httpBox.checked
                    text: "HTTP can expose credentials and contact data. Prefer HTTPS with a trusted certificate."
                    wrapMode: Text.WordWrap
                }
                RowLayout {
                    Layout.fillWidth: true
                    QQC2.Button {
                        text: "Save account"
                        highlighted: true
                        enabled: urlField.text.trim() !== "" && userField.text.trim() !== ""
                            && (page.selectedId !== "" || passwordField.text !== "")
                        onClicked: CardDAV.saveAccount(page.selectedId, {
                            name: nameField.text, url: urlField.text, user: userField.text,
                            enabled: enabledBox.checked, allowHttp: httpBox.checked
                        }, passwordField.text)
                    }
                    QQC2.Button {
                        text: "Sync now"
                        enabled: page.selected !== null && page.selected.enabled
                        onClicked: CardDAV.syncAccount(page.selectedId)
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.text: "Synchronize the saved account settings. Save edits first."
                    }
                    Item { Layout.fillWidth: true }
                }
            }
            QQC2.BusyIndicator {
                running: CardDAV.busy
                visible: running && !Demo.on
                implicitWidth: Kirigami.Units.gridUnit * 2
                implicitHeight: implicitWidth
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: !Demo.on && CardDAV.status !== ""
                text: CardDAV.status
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
            }
            Kirigami.Separator { Layout.fillWidth: true; visible: !Demo.on }
            QQC2.Label {
                Layout.fillWidth: true
                visible: !Demo.on && page.selected !== null
                text: page.selected ? "Address books: " + page.selected.books
                      + " | Cached email addresses: " + page.selected.count
                      + "\nLast successful sync: " + (page.selected.lastSync || "Never") : ""
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: !Demo.on && page.selected !== null && page.selected.error !== ""
                text: page.selected ? page.selected.error : ""
                textFormat: Text.PlainText
                wrapMode: Text.WordWrap
                color: Kirigami.Theme.negativeTextColor
            }
            QQC2.Label {
                Layout.fillWidth: true
                visible: !Demo.on
                text: "Enabled accounts synchronize at startup and every 30 minutes. Contacts are read-only and available offline in To, Cc and Bcc; a failed sync retains the last successful cache."
                wrapMode: Text.WordWrap
            }
        }
    }
    QQC2.Dialog {
        id: removeDialog
        title: "Remove CardDAV account?"
        modal: true
        parent: QQC2.Overlay.overlay
        anchors.centerIn: QQC2.Overlay.overlay
        width: Math.min(page.width, Kirigami.Units.gridUnit * 24)
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel
        contentItem: QQC2.Label {
            text: "Remove the saved account and local cache? No contacts will be changed on the server."
            wrapMode: Text.WordWrap
        }
        onAccepted: {
            CardDAV.removeAccount(page.selectedId)
            if (!page.accountById(page.selectedId, CardDAV.accounts)) page.selectAccount("")
        }
    }
}

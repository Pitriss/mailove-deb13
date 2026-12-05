// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QColor>
#include <QHash>
#include <QImage>
#include <QFileDialog>
#include <QFileSystemWatcher>
#include <QMenu>
#include <QObject>
#include <QPalette>
#include <QSystemTrayIcon>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>
#include <QWindow>
#include <QStringList>
#include <QVariantMap>
#include <memory>

// Resolve exact names and semantic alternatives in the active icon theme
// before falling back to the toolkit's normal icon lookup. No desktop- or
// distribution-specific theme names or installation paths are required.
class ThemeIcons : public QObject
{
    Q_OBJECT

public:
    using QObject::QObject;
    static QStringList searchPaths();
    static QString findIconFile(const QString &theme, const QStringList &roots,
                                const QStringList &names, int size);
    Q_INVOKABLE QVariantMap resolve(const QStringList &names, int size) const;
    static QImage ensureContrast(const QImage &input, const QColor &foreground, const QColor &background);
    Q_INVOKABLE QVariantMap visibleIcon(const QString &name, int size,
                                        const QColor &foreground, const QColor &background) const;
    Q_INVOKABLE QVariant visibleGlyph(const QString &name, int size,
                                      const QColor &foreground, const QColor &background) const;

private:
    mutable QHash<QString, QVariantMap> m_visibleIcons;
    mutable std::unique_ptr<QTemporaryDir> m_iconDirectory;
};

// The desktop QQC2 style draws using QStyle, but its Kirigami plugin gets
// colors from KColorScheme. Bridge the platform palette without modifying any
// system or user configuration, and leave KDE-aware platform themes alone.
class QtPaletteBridge : public QObject
{
public:
    explicit QtPaletteBridge(bool enabled, const QString &configPath = QString());
    static bool usesQt6ct(int argc, char **argv);
    // Returns false if no complete custom palette is selected. Never invent a theme.
    static bool readCustomPalette(const QString &configPath, QPalette &palette,
                                  QString *schemePath = nullptr);
    void watch();
    QString diagnostics() const;

protected:
    bool eventFilter(QObject *object, QEvent *event) override;

private:
    void synchronize();
    void refreshWatchPaths(const QString &schemePath);
    void refreshConfiguredPalette();
    bool m_enabled;
    bool m_watching = false;
    bool m_applying = false;
    bool m_customLoaded = false;
    bool m_styleLoaded = false;
    QString m_configPath;
    QString m_customSchemePath;
    QFileSystemWatcher m_configWatcher;
    QTimer m_refreshTimer;
    std::unique_ptr<QTemporaryDir> m_directory;
    QString m_schemePath;
    QPalette m_lastPalette;
    unsigned int m_generation = 0;
};

// The import picker must expose dot-directories (Thunderbird profiles, etc.)
// and use the same palette as the rest of Mailove, even under qt6ct.
class ImportFolderPicker : public QObject
{
    Q_OBJECT

public:
    explicit ImportFolderPicker(QObject *parent = nullptr) : QObject(parent) {}
    Q_INVOKABLE void open(QWindow *parent);
    static std::unique_ptr<QFileDialog> createDialog();

Q_SIGNALS:
    void folderSelected(const QUrl &folder);

private:
    std::unique_ptr<QFileDialog> m_dialog;
};

// Native QtWidgets tray icon. The QML main window owns visibility/geometry
// and the decision to quit; a tray icon alone must never strand a window.
class TrayController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool enabled READ enabled WRITE setEnabled NOTIFY enabledChanged)
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)
    Q_PROPERTY(bool showUnreadCount READ showUnreadCount WRITE setShowUnreadCount NOTIFY showUnreadCountChanged)
    Q_PROPERTY(bool largeUnreadDigits READ largeUnreadDigits WRITE setLargeUnreadDigits NOTIFY largeUnreadDigitsChanged)
    Q_PROPERTY(int unreadCount READ unreadCount WRITE setUnreadCount NOTIFY unreadCountChanged)
    Q_PROPERTY(QString unreadBadgeColor READ unreadBadgeColor WRITE setUnreadBadgeColor NOTIFY unreadBadgeColorChanged)

public:
    explicit TrayController(const QIcon &icon, QObject *parent = nullptr);
    ~TrayController() override;
    bool enabled() const { return m_enabled; }
    bool available() const { return m_available; }
    bool active() const { return m_active; }
    void setEnabled(bool enabled);
    bool showUnreadCount() const { return m_showUnreadCount; }
    bool largeUnreadDigits() const { return m_largeUnreadDigits; }
    int unreadCount() const { return m_unreadCount; }
    void setShowUnreadCount(bool enabled);
    void setLargeUnreadDigits(bool enabled);
    void setUnreadCount(int count);
    QString unreadBadgeColor() const { return m_unreadBadgeColor.name(); }
    void setUnreadBadgeColor(const QString &color);
    // An empty or invalid setting restores the original red; badges are opaque.
    static QColor defaultUnreadBadgeColor() { return QColor(0xb9, 0x1c, 0x1c); }
    static QColor badgeTextColor(const QColor &background);
    static QIcon iconWithUnreadCount(const QIcon &base, int count,
                                     const QColor &background = defaultUnreadBadgeColor(),
                                     bool largeDigits = false);
    Q_INVOKABLE bool quitting() const { return m_quitting; }
    Q_INVOKABLE void quitApplication();

Q_SIGNALS:
    void enabledChanged();
    void availableChanged();
    void activeChanged();
    void showUnreadCountChanged();
    void largeUnreadDigitsChanged();
    void unreadCountChanged();
    void unreadBadgeColorChanged();
    void toggleRequested();
    void quitRequested();

private:
    void refresh();
    void updateIcon();
    QIcon m_baseIcon;
    QMenu m_menu;
    QSystemTrayIcon m_icon;
    QTimer m_timer;
    bool m_enabled = false;
    bool m_available = false;
    bool m_active = false;
    bool m_quitting = false;
    bool m_showUnreadCount = false;
    bool m_largeUnreadDigits = false;
    int m_unreadCount = 0;
    QColor m_unreadBadgeColor = defaultUnreadBadgeColor();
};

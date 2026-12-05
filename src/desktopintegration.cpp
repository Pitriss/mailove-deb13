// SPDX-License-Identifier: LGPL-3.0-or-later
#include "desktopintegration.h"

#include <QAction>
#include <QApplication>
#include <QEvent>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFontMetrics>
#include <QHeaderView>
#include <QPainter>
#include <QPixmap>
#include <QRegularExpression>
#include <QSettings>
#include <QSet>
#include <QShortcut>
#include <QStandardPaths>
#include <QQuickStyle>
#include <QDebug>
#include <QStyle>
#include <QScopedValueRollback>
#include <QStringList>
#include <QVariant>
#include <QTextStream>
#include <cmath>
#include <cstdio>
#include <limits>

namespace
{
// Qt accepts a colon-separated list of platform themes; qt5ct is also a
// compatibility name understood by the Qt 6 configuration tool.
bool isQtCt(const QString &names)
{
    const auto list = names.split(u':', Qt::SkipEmptyParts);
    for (const QString &name : list) {
        if (name.compare(QStringLiteral("qt6ct"), Qt::CaseInsensitive) == 0
            || name.compare(QStringLiteral("qt5ct"), Qt::CaseInsensitive) == 0)
            return true;
    }
    return false;
}

QString qt6ctConfigPath()
{
    const QString relative = QStringLiteral("qt6ct/qt6ct.conf");
    const QString found = QStandardPaths::locate(QStandardPaths::GenericConfigLocation, relative);
    return found.isEmpty()
        ? QDir(QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation)).filePath(relative)
        : found;
}

QString resolveSchemePath(QString path, const QString &configPath)
{
    if (path.startsWith(QStringLiteral("~/")))
        path.replace(0, 1, QDir::homePath());
    // qt6ct supports environment variables in the configured file name.
    const QRegularExpression variables(QStringLiteral(R"(\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))"));
    int offset = 0;
    while (true) {
        const auto match = variables.match(path, offset);
        if (!match.hasMatch())
            break;
        const QString name = match.captured(1).isEmpty() ? match.captured(2) : match.captured(1);
        const QString value = qEnvironmentVariable(name.toLatin1().constData());
        if (value.isEmpty())
            return {};
        path.replace(match.capturedStart(), match.capturedLength(), value);
        offset = match.capturedStart() + value.size();
    }
    if (QDir::isRelativePath(path))
        path = QFileInfo(configPath).absoluteDir().filePath(path);
    return QDir::cleanPath(path);
}

void writeColor(QTextStream &out, const char *key, const QColor &color)
{
    out << key << '=' << color.red() << ',' << color.green() << ',' << color.blue() << '\n';
}

// KColorScheme 6.13 supports separate inactive color groups. Disabled colors
// are derived by KColorScheme from the scheme's state effects; QPalette has
// no counterparts for KDE's semantic positive/negative/neutral colors.
void writeColorSet(QTextStream &out, const QPalette &palette, const char *name,
                   QPalette::ColorRole background, QPalette::ColorRole foreground,
                   QPalette::ColorRole alternate)
{
    for (const auto group : {QPalette::Active, QPalette::Inactive}) {
        const auto color = [&](QPalette::ColorRole role) { return palette.color(group, role); };
        out << "[Colors:" << name << ']';
        if (group == QPalette::Inactive)
            out << "[Inactive]";
        out << '\n';
        writeColor(out, "BackgroundNormal", color(background));
        writeColor(out, "BackgroundAlternate", color(alternate));
        writeColor(out, "ForegroundNormal", color(foreground));
        writeColor(out, "ForegroundInactive", palette.color(QPalette::Disabled, foreground));
        writeColor(out, "ForegroundActive", color(foreground));
        writeColor(out, "ForegroundLink", color(QPalette::Link));
        writeColor(out, "ForegroundVisited", color(QPalette::LinkVisited));
        writeColor(out, "DecorationFocus", color(QPalette::Highlight));
        writeColor(out, "DecorationHover", color(QPalette::Highlight));
        out << '\n';
    }
}

QStringList standardIconRoots()
{
    QStringList roots{QStringLiteral(":/icons")};
    for (const auto &data : QStandardPaths::standardLocations(QStandardPaths::GenericDataLocation)) {
        roots.append(QDir(data).filePath(QStringLiteral("icons")));
        roots.append(QDir(data).filePath(QStringLiteral("pixmaps")));
    }
    roots.removeDuplicates();
    return roots;
}

void addIconRoot(QStringList &roots, const QString &path)
{
    if (path.isEmpty())
        return;
    const QString clean = QDir::cleanPath(path);
    if (QFileInfo(clean).isDir() && !roots.contains(clean))
        roots.append(clean);
}

bool isSimpleThemeName(const QString &name)
{
    return !name.isEmpty() && name != QStringLiteral(".") && name != QStringLiteral("..")
        && !name.contains(u'/') && !name.contains(u'\\');
}

QStringList listSetting(const QSettings &index, const QString &key)
{
    QStringList values;
    for (const auto &part : index.value(key).toStringList()) {
        for (const auto &value : part.split(u',', Qt::SkipEmptyParts)) {
            if (!value.trimmed().isEmpty())
                values.append(value.trimmed());
        }
    }
    values.removeDuplicates();
    return values;
}

// Rank files at the requested logical size using the icon-theme index. Keep
// directory/root order for ties, preferring scalable files only when their
// size range is as suitable as the best raster candidate.
int iconSizeDistance(const QSettings &index, const QString &directory, int size)
{
    const QString key = directory + u'/';
    const int nominal = qBound(1, index.value(key + QStringLiteral("Size"), 22).toInt(), 4096);
    const int scale = qBound(1, index.value(key + QStringLiteral("Scale"), 1).toInt(), 16);
    const QString type = index.value(key + QStringLiteral("Type"), QStringLiteral("Threshold")).toString();
    int low = nominal, high = nominal;
    if (type == QStringLiteral("Scalable")) {
        low = qBound(1, index.value(key + QStringLiteral("MinSize"), nominal).toInt(), 4096);
        high = qBound(low, index.value(key + QStringLiteral("MaxSize"), nominal).toInt(), 4096);
    } else if (type != QStringLiteral("Fixed")) {
        const int threshold = qBound(0, index.value(key + QStringLiteral("Threshold"), 2).toInt(), 4096);
        low = qMax(1, nominal - threshold);
        high = nominal + threshold;
    }
    low *= scale;
    high *= scale;
    return size < low ? low - size : size > high ? size - high : 0;
}

QString findThemeFile(const QString &theme, const QStringList &roots,
                      const QStringList &names, int size, QSet<QString> &visited)
{
    if (!isSimpleThemeName(theme) || visited.contains(theme))
        return {};
    visited.insert(theme);

    QStringList contentDirs;
    QString indexPath;
    QString section = QStringLiteral("Icon Theme/");
    for (const auto &root : roots) {
        const QString content = QDir(root).filePath(theme);
        if (!QFileInfo(content).isDir())
            continue;
        contentDirs.append(content);
        if (!indexPath.isEmpty())
            continue;
        const QString modern = QDir(content).filePath(QStringLiteral("index.theme"));
        const QString legacy = QDir(content).filePath(QStringLiteral("theme.desktop"));
        if (QFileInfo(modern).isFile()) {
            indexPath = modern;
        } else if (QFileInfo(legacy).isFile()) {
            indexPath = legacy;
            section = QStringLiteral("KDE Icon Theme/");
        }
    }
    if (indexPath.isEmpty())
        return {};
    const QSettings index(indexPath, QSettings::IniFormat);
    QStringList directories = listSetting(index, section + QStringLiteral("Directories"));
    directories.append(listSetting(index, section + QStringLiteral("ScaledDirectories")));
    // Some older themes declare the size groups without a complete directory
    // list. Qt itself also reads the groups ending in /Size.
    for (const auto &key : index.allKeys()) {
        if (key.endsWith(QStringLiteral("/Size")))
            directories.append(key.chopped(5));
    }
    directories.removeDuplicates();

    // Search all equivalent names in this theme first, before walking its
    // declared parents. A modern name in a fallback must not beat an older
    // name supplied by the user's selected theme.
    for (const auto &name : names) {
        if (!isSimpleThemeName(name))
            continue;
        QString best;
        int bestDistance = std::numeric_limits<int>::max();
        for (const auto &directory : directories) {
            const QString clean = QDir::cleanPath(directory);
            if (QDir::isAbsolutePath(clean) || clean == QStringLiteral("..")
                || clean.startsWith(QStringLiteral("../")))
                continue;
            const int distance = iconSizeDistance(index, directory, size);
            if (distance > bestDistance)
                continue;
            for (const auto &content : contentDirs) {
                const QDir iconDir(QDir(content).filePath(clean));
                for (const auto &extension : {QStringLiteral(".svg"), QStringLiteral(".png"), QStringLiteral(".xpm")}) {
                    const QString file = iconDir.filePath(name + extension);
                    const QFileInfo info(file);
                    if (!info.isFile() || !info.isReadable())
                        continue;
                    if (best.isEmpty() || distance < bestDistance) {
                        best = file;
                        bestDistance = distance;
                    }
                }
            }
        }
        if (!best.isEmpty())
            return best;
    }
    for (const auto &parent : listSetting(index, section + QStringLiteral("Inherits"))) {
        const QString file = findThemeFile(parent, roots, names, size, visited);
        if (!file.isEmpty())
            return file;
    }
    return {};
}
} // namespace

QStringList ThemeIcons::searchPaths()
{
    // Preserve the platform's order and include the normal XDG data roots.
    QStringList roots = QIcon::themeSearchPaths();
    addIconRoot(roots, QDir::home().filePath(QStringLiteral(".icons")));
    for (const auto &path : standardIconRoots())
        addIconRoot(roots, path);

    // A desktop or application installed below a nonstandard prefix may
    // advertise its bin directory in PATH but omit its share from XDG data.
    // Discover the conventional sibling share/icons, without naming any
    // desktop, distribution, or installation prefix. Never scan the disk.
    const auto executablePaths = qEnvironmentVariable("PATH").split(QDir::listSeparator(), Qt::SkipEmptyParts);
    for (const auto &path : executablePaths) {
        if (!QDir::isAbsolutePath(path))
            continue;
        QDir bin(QDir::cleanPath(path));
        if (bin.dirName() != QStringLiteral("bin") && bin.dirName() != QStringLiteral("sbin"))
            continue;
        if (bin.cdUp())
            addIconRoot(roots, bin.filePath(QStringLiteral("share/icons")));
    }
    return roots;
}

QString ThemeIcons::findIconFile(const QString &theme, const QStringList &roots,
                                 const QStringList &names, int size)
{
    QSet<QString> visited;
    return findThemeFile(theme, roots, names, qBound(1, size, 4096), visited);
}

QVariantMap ThemeIcons::resolve(const QStringList &names, int size) const
{
    const QString primary = names.value(0);
    QString name = primary;
    QUrl source;
    const QString theme = QIcon::themeName();
    const QString file = findIconFile(theme, searchPaths(), names, size);
    if (!file.isEmpty()) {
        // For an ordinary modern icon keep the native named-icon engine,
        // including symbolic recoloring. For an alternative or a theme found
        // only in additional roots use the exact asset; the desktop-style
        // engine may otherwise select the unrelated fallback theme again.
        bool standardRoot = false;
        for (const auto &root : standardIconRoots()) {
            if (file.startsWith(QDir::cleanPath(root) + u'/')) {
                standardRoot = true;
                break;
            }
        }
        if (QFileInfo(file).completeBaseName() != primary || !standardRoot) {
            name.clear();
            source = file.startsWith(QStringLiteral(":/"))
                ? QUrl(QStringLiteral("qrc") + file) : QUrl::fromLocalFile(file);
        }
    } else {
        // Only now allow Qt's usual fallback theme/unthemed lookup.
        for (const auto &candidate : names) {
            if (QIcon::hasThemeIcon(candidate)) {
                name = candidate;
                break;
            }
        }
    }
    if (QCoreApplication::arguments().contains(QStringLiteral("--theme-diagnostics"))) {
        std::fprintf(stderr, "MAILOVE_ICONS theme=%s requested=%s chosen=%s asset=%s\n",
                     qPrintable(theme), qPrintable(primary),
                     qPrintable(name.isEmpty() ? source.toString() : name),
                     qPrintable(file.isEmpty() ? QStringLiteral("(fallback)") : file));
    }
    return {{QStringLiteral("name"), name}, {QStringLiteral("source"), source}};
}

namespace
{
QStringList iconAlternatives(const QString &name)
{
    // Modern Freedesktop names and older KDE/TDE names describe the same
    // action. Search them together in the selected theme before any fallback.
    static const QHash<QString, QStringList> aliases = {
        {QStringLiteral("user-identity"), {QStringLiteral("identity"), QStringLiteral("personal"), QStringLiteral("preferences-desktop-user"), QStringLiteral("user-info"), QStringLiteral("user"), QStringLiteral("kuser"), QStringLiteral("system-users"), QStringLiteral("addressbook")}},
        {QStringLiteral("settings-configure"), {QStringLiteral("configure"), QStringLiteral("preferences-system"), QStringLiteral("preferences-desktop"), QStringLiteral("kcontrol")}},
        {QStringLiteral("configure"), {QStringLiteral("settings-configure"), QStringLiteral("preferences-system"), QStringLiteral("preferences-desktop"), QStringLiteral("kcontrol")}},
        {QStringLiteral("view-list-text"), {QStringLiteral("text-x-log"), QStringLiteral("toggle_log"), QStringLiteral("document-properties"), QStringLiteral("text-x-generic"), QStringLiteral("log")}},
        {QStringLiteral("preferences-desktop-theme"), {QStringLiteral("preferences-desktop-appearance"), QStringLiteral("appearance"), QStringLiteral("looknfeel"), QStringLiteral("style")}},
        {QStringLiteral("preferences-desktop-notification"), {QStringLiteral("preferences-system-notifications"), QStringLiteral("bell"), QStringLiteral("knotify")}},
        {QStringLiteral("dialog-password"), {QStringLiteral("object-locked"), QStringLiteral("password"), QStringLiteral("lock"), QStringLiteral("encrypted")}},
        {QStringLiteral("input-keyboard"), {QStringLiteral("preferences-desktop-keyboard"), QStringLiteral("keyboard")}},
        {QStringLiteral("configure-toolbars"), {QStringLiteral("configure_toolbars"), QStringLiteral("configure")}},
        {QStringLiteral("help-about"), {QStringLiteral("help_about"), QStringLiteral("documentinfo"), QStringLiteral("info")}},
        {QStringLiteral("arrow-down"), {QStringLiteral("arrow-down-symbolic"), QStringLiteral("go-down"), QStringLiteral("1down"), QStringLiteral("down")}},
        {QStringLiteral("arrow-up"), {QStringLiteral("arrow-up-symbolic"), QStringLiteral("go-up"), QStringLiteral("1up"), QStringLiteral("up")}},
        {QStringLiteral("arrow-right"), {QStringLiteral("arrow-right-symbolic"), QStringLiteral("go-next"), QStringLiteral("1rightarrow"), QStringLiteral("forward")}},
        {QStringLiteral("go-up"), {QStringLiteral("arrow-up"), QStringLiteral("1up"), QStringLiteral("up")}},
        {QStringLiteral("go-down"), {QStringLiteral("arrow-down"), QStringLiteral("1down"), QStringLiteral("down")}},
        {QStringLiteral("view-sort-descending"), {QStringLiteral("view-sort-descending-symbolic"), QStringLiteral("sort_descending"), QStringLiteral("arrow-down"), QStringLiteral("1down")}},
        {QStringLiteral("view-sort-ascending"), {QStringLiteral("view-sort-ascending-symbolic"), QStringLiteral("sort_ascending"), QStringLiteral("arrow-up"), QStringLiteral("1up")}},
        {QStringLiteral("list-add"), {QStringLiteral("add"), QStringLiteral("plus"), QStringLiteral("filenew")}},
        {QStringLiteral("list-remove"), {QStringLiteral("remove"), QStringLiteral("minus"), QStringLiteral("editdelete")}},
        {QStringLiteral("mail-message-new"), {QStringLiteral("mail-new"), QStringLiteral("mail_new"), QStringLiteral("mail-message"), QStringLiteral("mail_generic")}},
        {QStringLiteral("mail-message"), {QStringLiteral("mail-generic"), QStringLiteral("mail_generic"), QStringLiteral("message")}},
        {QStringLiteral("mail-folder-inbox"), {QStringLiteral("folder-inbox"), QStringLiteral("folder_inbox"), QStringLiteral("mail_get"), QStringLiteral("folder-mail"), QStringLiteral("folder")}},
        {QStringLiteral("mail-folder-sent"), {QStringLiteral("folder-sent"), QStringLiteral("folder_sent"), QStringLiteral("folder-mail"), QStringLiteral("folder")}},
        {QStringLiteral("mail-folder-outbox"), {QStringLiteral("folder-outbox"), QStringLiteral("folder_outbox"), QStringLiteral("folder-mail"), QStringLiteral("folder")}},
        {QStringLiteral("folder-mail"), {QStringLiteral("folder_mail"), QStringLiteral("folder")}},
        {QStringLiteral("user-trash"), {QStringLiteral("trashcan_empty"), QStringLiteral("trashcan_full"), QStringLiteral("trash"), QStringLiteral("folder")}},
        {QStringLiteral("document-edit"), {QStringLiteral("edit"), QStringLiteral("document-properties"), QStringLiteral("editfile"), QStringLiteral("folder_drafts"), QStringLiteral("folder")}},
        {QStringLiteral("mail-mark-read"), {QStringLiteral("mail-read"), QStringLiteral("mail_read"), QStringLiteral("mail_generic")}},
        {QStringLiteral("mail-mark-unread"), {QStringLiteral("mail-unread"), QStringLiteral("mail_unread"), QStringLiteral("mail_new")}},
        {QStringLiteral("mail-mark-junk"), {QStringLiteral("mail-spam"), QStringLiteral("mail_spam"), QStringLiteral("folder_spam"), QStringLiteral("dialog-warning"), QStringLiteral("folder")}},
        {QStringLiteral("mail-mark-notjunk"), {QStringLiteral("mail-notspam"), QStringLiteral("mail_ham")}},
        {QStringLiteral("mail-forward"), {QStringLiteral("mail_forward"), QStringLiteral("mail-forwarded"), QStringLiteral("forward")}},
        {QStringLiteral("mail-forwarded"), {QStringLiteral("mail_forwarded"), QStringLiteral("mail_forward"), QStringLiteral("mail-forward"), QStringLiteral("forward")}},
        {QStringLiteral("mail-attachment"), {QStringLiteral("mail_attachment"), QStringLiteral("attachment"), QStringLiteral("paperclip"), QStringLiteral("attach")}},
        {QStringLiteral("mail-signed"), {QStringLiteral("mail_signed"), QStringLiteral("signature"), QStringLiteral("application-pgp-signature"), QStringLiteral("pgp-signature")}},
        {QStringLiteral("mail-encrypted"), {QStringLiteral("mail_encrypted"), QStringLiteral("encrypted"), QStringLiteral("object-locked"), QStringLiteral("lock")}},
        {QStringLiteral("object-locked"), {QStringLiteral("locked"), QStringLiteral("lock"), QStringLiteral("encrypted")}},
        {QStringLiteral("view-calendar"), {QStringLiteral("x-office-calendar"), QStringLiteral("calendar"), QStringLiteral("korganizer")}},
        {QStringLiteral("application-pgp-keys"), {QStringLiteral("application-pgp-key"), QStringLiteral("pgp-keys"), QStringLiteral("kgpg"), QStringLiteral("key")}},
        {QStringLiteral("view-refresh"), {QStringLiteral("reload"), QStringLiteral("refresh"), QStringLiteral("view_refresh")}},
        {QStringLiteral("documentinfo"), {QStringLiteral("document-properties"), QStringLiteral("documentinfo-symbolic"), QStringLiteral("info")}},
        {QStringLiteral("document-import"), {QStringLiteral("document-open"), QStringLiteral("fileimport"), QStringLiteral("fileopen"), QStringLiteral("import")}},
        {QStringLiteral("document-save"), {QStringLiteral("filesave"), QStringLiteral("save")}},
        {QStringLiteral("document-save-as"), {QStringLiteral("filesaveas"), QStringLiteral("document-save"), QStringLiteral("filesave")}},
        {QStringLiteral("document-send"), {QStringLiteral("mail-send"), QStringLiteral("mail_send"), QStringLiteral("send")}},
        {QStringLiteral("edit-copy"), {QStringLiteral("editcopy"), QStringLiteral("copy")}},
        {QStringLiteral("edit-delete"), {QStringLiteral("editdelete"), QStringLiteral("delete"), QStringLiteral("trashcan_empty")}},
        {QStringLiteral("edit-delete-remove"), {QStringLiteral("edit-delete"), QStringLiteral("editdelete"), QStringLiteral("remove")}},
        {QStringLiteral("edit-clear"), {QStringLiteral("editclear"), QStringLiteral("clear")}},
        {QStringLiteral("edit-rename"), {QStringLiteral("editrename"), QStringLiteral("rename"), QStringLiteral("edit")}},
        {QStringLiteral("edit-undo"), {QStringLiteral("editundo"), QStringLiteral("undo")}},
        {QStringLiteral("edit-table-insert-row-below"), {QStringLiteral("table-insert-row"), QStringLiteral("insert_table_row"), QStringLiteral("list-add"), QStringLiteral("add")}},
        {QStringLiteral("format-text-bold"), {QStringLiteral("text_bold"), QStringLiteral("bold")}},
        {QStringLiteral("format-text-italic"), {QStringLiteral("text_italic"), QStringLiteral("italic")}},
        {QStringLiteral("format-list-unordered"), {QStringLiteral("text_block"), QStringLiteral("text_list")}},
        {QStringLiteral("format-list-ordered"), {QStringLiteral("text_list_number"), QStringLiteral("text_list")}},
        {QStringLiteral("insert-link"), {QStringLiteral("insert_link"), QStringLiteral("link")}},
        {QStringLiteral("color-picker"), {QStringLiteral("colorpicker"), QStringLiteral("kcolorchooser")}},
        {QStringLiteral("search"), {QStringLiteral("edit-find"), QStringLiteral("find"), QStringLiteral("search")}},
        {QStringLiteral("download"), {QStringLiteral("go-down"), QStringLiteral("fileexport"), QStringLiteral("down")}},
        {QStringLiteral("image-x-generic"), {QStringLiteral("image"), QStringLiteral("image-x-generic-symbolic")}},
        {QStringLiteral("dialog-ok"), {QStringLiteral("dialog-ok-apply"), QStringLiteral("ok"), QStringLiteral("apply")}},
        {QStringLiteral("dialog-cancel"), {QStringLiteral("cancel"), QStringLiteral("stop")}},
        {QStringLiteral("window-close"), {QStringLiteral("dialog-close"), QStringLiteral("window_close"), QStringLiteral("close"), QStringLiteral("fileclose")}},
        {QStringLiteral("dialog-close"), {QStringLiteral("window-close"), QStringLiteral("close"), QStringLiteral("fileclose")}},
        {QStringLiteral("dialog-warning"), {QStringLiteral("messagebox_warning"), QStringLiteral("warning")}},
        {QStringLiteral("system-reboot"), {QStringLiteral("reload"), QStringLiteral("restart")}},
        {QStringLiteral("network-connect"), {QStringLiteral("network_connect"), QStringLiteral("network"), QStringLiteral("connect")}},
        {QStringLiteral("network-disconnect"), {QStringLiteral("network_disconnect"), QStringLiteral("disconnect"), QStringLiteral("network-offline")}},
    };
    const QString base = name.endsWith(QStringLiteral("-symbolic")) ? name.chopped(9) : name;
    QStringList names{name, base};
    names.append(aliases.value(base));
    for (const auto &candidate : QStringList(names)) {
        QString old = candidate;
        old.replace(u'-', u'_');
        names.append(old);
    }
    if (!name.endsWith(QStringLiteral("-symbolic")))
        names.append(name + QStringLiteral("-symbolic"));
    names.removeDuplicates();
    return names;
}

double iconLuminance(const QColor &c)
{
    const auto linear = [](double v) {
        return v <= 0.04045 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * linear(c.redF()) + 0.7152 * linear(c.greenF()) + 0.0722 * linear(c.blueF());
}

double iconContrast(const QColor &a, const QColor &b)
{
    const double x = iconLuminance(a), y = iconLuminance(b);
    return (qMax(x, y) + 0.05) / (qMin(x, y) + 0.05);
}
} // namespace

QImage ThemeIcons::ensureContrast(const QImage &input, const QColor &foreground, const QColor &background)
{
    if (input.isNull() || !foreground.isValid() || !background.isValid() || background.alpha() != 255)
        return input;
    const QImage pixels = input.convertToFormat(QImage::Format_ARGB32);
    // Preserve colored theme artwork when a substantial part of its visible
    // shape already contrasts with the surface. Ignore antialiased edge pixels.
    int solid = 0, visible = 0;
    QColor first;
    bool varied = false;
    for (int y = 0; y < pixels.height(); ++y) {
        const auto *line = reinterpret_cast<const QRgb *>(pixels.constScanLine(y));
        for (int x = 0; x < pixels.width(); ++x) {
            if (qAlpha(line[x]) < 160) continue;
            const QColor pixel = QColor::fromRgb(line[x]);
            if (!solid) first = pixel;
            else if (qAbs(pixel.red() - first.red()) > 24
                     || qAbs(pixel.green() - first.green()) > 24
                     || qAbs(pixel.blue() - first.blue()) > 24) varied = true;
            ++solid;
            if (iconContrast(pixel, background) >= 3.0) ++visible;
        }
    }
    if (!solid || visible * 2 >= solid)
        return input;
    QColor ink = foreground;
    ink.setAlpha(255);
    if (iconContrast(ink, background) < 3.0)
        ink = iconContrast(Qt::white, background) >= iconContrast(Qt::black, background)
            ? QColor(Qt::white) : QColor(Qt::black);
    // Recolor monochrome silhouettes; for low-contrast multicolor artwork,
    // lift only the dark-on-dark (or light-on-light) pixels toward readable
    // ink rather than flattening opaque icons into featureless rectangles.
    QImage result = pixels;
    for (int y = 0; y < result.height(); ++y) {
        auto *line = reinterpret_cast<QRgb *>(result.scanLine(y));
        for (int x = 0; x < result.width(); ++x) {
            const int alpha = qAlpha(line[x]);
            if (!alpha) continue;
            QColor pixel = QColor::fromRgb(line[x]);
            if (!varied) {
                pixel = ink;
            } else if (iconContrast(pixel, background) < 3.0) {
                const QColor original = pixel;
                double low = 0, high = 1;
                for (int i = 0; i < 8; ++i) {
                    const double t = (low + high) / 2;
                    const QColor mixed = QColor::fromRgbF(
                        original.redF() + (ink.redF() - original.redF()) * t,
                        original.greenF() + (ink.greenF() - original.greenF()) * t,
                        original.blueF() + (ink.blueF() - original.blueF()) * t);
                    if (iconContrast(mixed, background) >= 3.0) {
                        high = t;
                    } else {
                        low = t;
                    }
                }
                pixel = QColor::fromRgbF(original.redF() + (ink.redF() - original.redF()) * high,
                                         original.greenF() + (ink.greenF() - original.greenF()) * high,
                                         original.blueF() + (ink.blueF() - original.blueF()) * high);
            }
            line[x] = qRgba(pixel.red(), pixel.green(), pixel.blue(), alpha);
        }
    }
    return result;
}

QVariantMap ThemeIcons::visibleIcon(const QString &name, int size,
                                    const QColor &foreground, const QColor &background) const
{
    const auto result = [](const QString &iconName, const QUrl &source) {
        return QVariantMap{{QStringLiteral("name"), iconName}, {QStringLiteral("source"), source}};
    };
    if (name.isEmpty()) return result({}, {});
    size = qBound(8, size, 128);
    const QString theme = QIcon::themeName();
    const QString fallback = QIcon::fallbackThemeName();
    const QString key = QStringList{theme, fallback, name, QString::number(size),
        foreground.name(QColor::HexArgb), background.name(QColor::HexArgb)}.join(u'\n');
    if (const auto it = m_visibleIcons.constFind(key); it != m_visibleIcons.cend())
        return it.value();

    const QStringList names = iconAlternatives(name);
    const auto roots = searchPaths();
    QString file = findIconFile(theme, roots, names, size);
    if (file.isEmpty() && fallback != theme)
        file = findIconFile(fallback, roots, names, size);
    if (file.isEmpty())
        file = findIconFile(QStringLiteral("hicolor"), roots, names, size);
    QIcon icon;
    QString resolvedName = name;
    if (!file.isEmpty()) {
        icon = QIcon(file);
    } else {
        for (const auto &candidate : names) {
            icon = QIcon::fromTheme(candidate);
            if (!icon.isNull()) {
                resolvedName = candidate;
                break;
            }
        }
    }
    // Retain the exact selected-theme asset when it is already readable. For
    // an unreadable one or a Qt-only fallback, supply a real PNG file to the
    // native desktop style (it cannot consume an image:// provider URL).
    QUrl source;
    if (!file.isEmpty())
        source = file.startsWith(QStringLiteral(":/"))
            ? QUrl(QStringLiteral("qrc") + file) : QUrl::fromLocalFile(file);
    if (!icon.isNull()) {
        QImage original = icon.pixmap(QSize(size * 2, size * 2)).toImage();
        original.setDevicePixelRatio(1.0);
        if (!original.isNull()) {
            const QImage readable = ensureContrast(original, foreground, background);
            if (source.isEmpty() || readable.cacheKey() != original.cacheKey()) {
                if (!m_iconDirectory)
                    m_iconDirectory = std::make_unique<QTemporaryDir>(QDir(QDir::tempPath()).filePath(QStringLiteral("mailove-icons-XXXXXX")));
                if (m_iconDirectory->isValid()) {
                    const QString png = m_iconDirectory->filePath(QString::number(m_visibleIcons.size()) + QStringLiteral(".png"));
                    if (readable.save(png, "PNG")) source = QUrl::fromLocalFile(png);
                }
            }
        }
    }
    const auto out = source.isEmpty() ? result(resolvedName, {}) : result({}, source);
    m_visibleIcons.insert(key, out);
    return out;
}

QVariant ThemeIcons::visibleGlyph(const QString &name, int size,
                                  const QColor &foreground, const QColor &background) const
{
    const auto icon = visibleIcon(name, size, foreground, background);
    const auto source = icon.value(QStringLiteral("source")).toUrl();
    return source.isEmpty() ? icon.value(QStringLiteral("name")) : QVariant::fromValue(source);
}


bool QtPaletteBridge::usesQt6ct(int argc, char **argv)
{
    // Read the command line before QApplication removes Qt's own options.
    for (int i = 1; i < argc; ++i) {
        const QString argument = QString::fromLocal8Bit(argv[i]);
        if (argument == QStringLiteral("-platformtheme")
            || argument == QStringLiteral("--platformtheme")) {
            if (i + 1 < argc)
                return isQtCt(QString::fromLocal8Bit(argv[i + 1]));
        }
        if (argument.startsWith(QStringLiteral("-platformtheme="))
            || argument.startsWith(QStringLiteral("--platformtheme=")))
            return isQtCt(argument.section(u'=', 1));
    }
    const QString qt6Theme = qEnvironmentVariable("QT_QPA_PLATFORMTHEME_QT6");
    return isQtCt(qt6Theme.isEmpty() ? qEnvironmentVariable("QT_QPA_PLATFORMTHEME") : qt6Theme);
}

bool QtPaletteBridge::readCustomPalette(const QString &configPath, QPalette &palette,
                                        QString *schemePath)
{
    if (schemePath)
        schemePath->clear();
    if (!QFileInfo(configPath).isFile())
        return false;
    QSettings config(configPath, QSettings::IniFormat);
    if (!config.value(QStringLiteral("Appearance/custom_palette"), false).toBool())
        return false;
    const QString rawPath = config.value(QStringLiteral("Appearance/color_scheme_path")).toString();
    if (rawPath.isEmpty())
        return false;
    const QString path = resolveSchemePath(rawPath, configPath);
    if (schemePath)
        *schemePath = path;
    if (!QFileInfo(path).isFile() || !QFileInfo(path).isReadable())
        return false;
    QSettings scheme(path, QSettings::IniFormat);
    const auto decode = [&](QPalette::ColorGroup group, const QString &key, QPalette &result) {
        const QStringList colors = scheme.value(QStringLiteral("ColorScheme/") + key).toStringList();
        // Qt 5 / older Qt 6 palettes contain 21 roles; Accent was added in 6.6.
        if (colors.size() < int(QPalette::PlaceholderText) + 1)
            return false;
        for (int i = 0; i < int(QPalette::NColorRoles); ++i) {
            const auto role = static_cast<QPalette::ColorRole>(i);
            if (role == QPalette::NoRole)
                continue;
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
            const int index = role == QPalette::Accent && i >= colors.size()
                ? int(QPalette::Highlight) : i;
#else
            const int index = i;
#endif
            if (index >= colors.size())
                return false;
            const QColor color(colors.at(index));
            if (!color.isValid())
                return false;
            result.setColor(group, role, color);
        }
        return true;
    };
    QPalette result = palette;
    if (!decode(QPalette::Active, QStringLiteral("active_colors"), result)
        || !decode(QPalette::Inactive, QStringLiteral("inactive_colors"), result)
        || !decode(QPalette::Disabled, QStringLiteral("disabled_colors"), result)
        || scheme.status() != QSettings::NoError || config.status() != QSettings::NoError)
        return false;
    palette = result;
    return true;
}

QtPaletteBridge::QtPaletteBridge(bool enabled, const QString &configPath)
    : m_enabled(enabled), m_configPath(configPath.isEmpty() ? qt6ctConfigPath() : configPath)
{
    m_refreshTimer.setSingleShot(true);
    m_refreshTimer.setInterval(150);
    connect(&m_refreshTimer, &QTimer::timeout, this, &QtPaletteBridge::refreshConfiguredPalette);
    connect(&m_configWatcher, &QFileSystemWatcher::fileChanged, this,
            [this] { m_refreshTimer.start(); });
    connect(&m_configWatcher, &QFileSystemWatcher::directoryChanged, this,
            [this] { m_refreshTimer.start(); });
    synchronize();
}

void QtPaletteBridge::watch()
{
    if (!m_enabled || m_watching)
        return;
    // Publish before Kirigami receives an ApplicationPaletteChange event.
    m_watching = true;
    qApp->installEventFilter(this);
    synchronize();
    // qt6ct applies its own startup settings via a queued invocation. Do not
    // set AA_SetPalette before that runs: qt6ct interprets it as an opt-out.
    QTimer::singleShot(0, this, &QtPaletteBridge::refreshConfiguredPalette);
}

void QtPaletteBridge::refreshWatchPaths(const QString &schemePath)
{
    if (!m_watching)
        return;
    QStringList wanted;
    for (const auto &path : {m_configPath, schemePath}) {
        if (path.isEmpty())
            continue;
        const QFileInfo file(path);
        if (file.isFile())
            wanted.append(file.absoluteFilePath());
        if (file.absoluteDir().exists())
            wanted.append(file.absolutePath());
    }
    wanted.removeDuplicates();
    const QStringList watched = m_configWatcher.files() + m_configWatcher.directories();
    for (const auto &path : watched)
        if (!wanted.contains(path))
            m_configWatcher.removePath(path);
    for (const auto &path : wanted)
        if (!watched.contains(path))
            m_configWatcher.addPath(path);
}

void QtPaletteBridge::refreshConfiguredPalette()
{
    if (!m_enabled || m_applying)
        return;
    QScopedValueRollback<bool> applying(m_applying, true);
    synchronize();
    // If Qt was initialized with its fallback light palette, use the actual
    // selected qt6ct colors for both widgets and Qt Quick controls, including
    // the default palette of the selected widget style. A palette that already
    // agrees is left untouched.
    if ((m_customLoaded || m_styleLoaded) && !m_schemePath.isEmpty()
        && QApplication::palette() != m_lastPalette)
        QApplication::setPalette(m_lastPalette);
}

QString QtPaletteBridge::diagnostics() const
{
    const QPalette palette = QApplication::palette();
    const QString source = m_customLoaded ? QStringLiteral("custom")
        : m_styleLoaded ? QStringLiteral("style-default") : QStringLiteral("native");
    return QStringLiteral("qt6ct=%1 custom=%2 widget=%3 quick=%4 qt.window=%5 qt.base=%6 qt.text=%7 scheme=%8")
        .arg(m_enabled ? QStringLiteral("yes") : QStringLiteral("no"),
             m_customLoaded ? QStringLiteral("loaded") : QStringLiteral("not-loaded"),
             QApplication::style()->objectName(), QQuickStyle::name(),
             palette.color(QPalette::Window).name(), palette.color(QPalette::Base).name(),
             palette.color(QPalette::WindowText).name(),
             m_customSchemePath.isEmpty() ? QStringLiteral("(none)") : m_customSchemePath)
        + QStringLiteral(" source=%1 style.window=%2")
              .arg(source, QApplication::style()->standardPalette().color(QPalette::Window).name());
}

bool QtPaletteBridge::eventFilter(QObject *object, QEvent *event)
{
    if (object == qApp && event->type() == QEvent::ApplicationPaletteChange)
        synchronize();
    return false;
}

void QtPaletteBridge::synchronize()
{
    if (!m_enabled)
        return;
    const QString platformScheme = qApp->property("KDE_COLOR_SCHEME_PATH").toString();
    const QPalette nativePalette = QApplication::palette();
    QPalette palette = nativePalette;
    m_customLoaded = readCustomPalette(m_configPath, palette, &m_customSchemePath);
    m_styleLoaded = false;
    refreshWatchPaths(m_customSchemePath);
    // If a patched platform plugin supplies a KDE scheme, keep it unless a
    // complete, explicitly selected qt6ct custom palette takes precedence.
    if (!m_customLoaded && !platformScheme.isEmpty() && platformScheme != m_schemePath)
        return;
    // qt6ct's own preview uses the selected QStyle's standardPalette() when
    // "Default" is selected. The qt6ct proxy forwards that call to its real
    // base style (e.g. Oxygen), which may return a dark palette even when the
    // generic QApplication palette is light. Never use the inactive custom
    // color_scheme_path in this mode, nor invent a fallback dark scheme.
    if (!m_customLoaded && QFileInfo(m_configPath).isFile()) {
        QSettings config(m_configPath, QSettings::IniFormat);
        if (!config.value(QStringLiteral("Appearance/custom_palette"), false).toBool()
            && config.status() == QSettings::NoError) {
            palette = QApplication::style()->standardPalette();
            m_styleLoaded = true;
        }
    }
    if ((m_customLoaded || m_styleLoaded) && m_watching && !m_applying
        && nativePalette != palette)
        m_refreshTimer.start();
    if (!m_schemePath.isEmpty() && platformScheme == m_schemePath && palette == m_lastPalette)
        return;
    if (!m_directory)
        m_directory = std::make_unique<QTemporaryDir>();
    if (!m_directory->isValid()) {
        qWarning("qt6ct: cannot create temporary color scheme directory");
        m_customLoaded = false;
        m_styleLoaded = false;
        return;
    }
    // KSharedConfig caches by filename. A different path on each palette
    // change ensures that even already-loaded Kirigami objects see new data.
    const QString path = m_directory->filePath(QStringLiteral("qt6ct-%1.colors").arg(++m_generation));
    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
        qWarning("qt6ct: cannot write temporary color scheme");
        m_customLoaded = false;
        m_styleLoaded = false;
        return;
    }
    QTextStream out(&file);
    out << "[ColorEffects:Inactive]\nEnable=false\nChangeSelectionColor=false\n\n";
    writeColorSet(out, palette, "Window", QPalette::Window, QPalette::WindowText, QPalette::Window);
    writeColorSet(out, palette, "View", QPalette::Base, QPalette::Text, QPalette::AlternateBase);
    writeColorSet(out, palette, "Button", QPalette::Button, QPalette::ButtonText, QPalette::Button);
    writeColorSet(out, palette, "Selection", QPalette::Highlight, QPalette::HighlightedText, QPalette::Highlight);
    writeColorSet(out, palette, "Tooltip", QPalette::ToolTipBase, QPalette::ToolTipText, QPalette::ToolTipBase);
    writeColorSet(out, palette, "Header", QPalette::Window, QPalette::WindowText, QPalette::Window);
    writeColorSet(out, palette, "Complementary", QPalette::Window, QPalette::WindowText, QPalette::Window);
    out.flush();
    if (out.status() != QTextStream::Ok || !file.flush()) {
        qWarning("qt6ct: failed to write temporary color scheme");
        m_customLoaded = false;
        m_styleLoaded = false;
        return;
    }
    file.close();
    m_schemePath = path;
    m_lastPalette = palette;
    qApp->setProperty("KDE_COLOR_SCHEME_PATH", path);
    qInfo("qt6ct: palette bridge active, widget style=%s, window=%s, text=%s",
          qPrintable(QApplication::style()->objectName()),
          qPrintable(palette.color(QPalette::Window).name()),
          qPrintable(palette.color(QPalette::WindowText).name()));
}

namespace
{
void applyImportDialogPalette(QFileDialog &dialog)
{
    // Use the effective Qt palette after the qt6ct bridge has synchronized.
    // Explicit roles prevent a class-specific palette from leaving the
    // directory-list header with a light background and dark-theme text.
    QPalette palette = QApplication::palette();
    for (const auto group : {QPalette::Active, QPalette::Inactive, QPalette::Disabled}) {
        for (int i = 0; i < int(QPalette::NColorRoles); ++i) {
            const auto role = static_cast<QPalette::ColorRole>(i);
            if (role != QPalette::NoRole) {
                const QBrush brush = palette.brush(group, role);
                palette.setBrush(group, role, brush);
            }
        }
    }
    dialog.setPalette(palette);
    for (auto *header : dialog.findChildren<QHeaderView *>())
        header->setPalette(palette);
}
} // namespace

std::unique_ptr<QFileDialog> ImportFolderPicker::createDialog()
{
    auto dialog = std::make_unique<QFileDialog>();
    // Only the mbox picker uses the widget implementation. A platform or
    // Qt Quick folder dialog may offer no hidden-directory control at all.
    dialog->setOption(QFileDialog::DontUseNativeDialog, true);
    dialog->setWindowTitle(tr("Choose a folder of mbox files"));
    dialog->setFileMode(QFileDialog::Directory);
    dialog->setOption(QFileDialog::ShowDirsOnly, true);
    dialog->setFilter(dialog->filter() | QDir::Hidden);
    dialog->setWindowModality(Qt::ApplicationModal);
    applyImportDialogPalette(*dialog);

    // QFileDialog also exposes Show hidden files in the file-view context
    // menu; setFilter keeps that action in sync with this keyboard shortcut.
    auto *toggleHidden = new QShortcut(QKeySequence(QStringLiteral("Ctrl+H")), dialog.get());
    QObject::connect(toggleHidden, &QShortcut::activated, dialog.get(), [picker = dialog.get()] {
        auto filters = picker->filter();
        filters.setFlag(QDir::Hidden, !filters.testFlag(QDir::Hidden));
        picker->setFilter(filters);
    });
    return dialog;
}

void ImportFolderPicker::open(QWindow *parent)
{
    if (!m_dialog) {
        m_dialog = createDialog();
        connect(m_dialog.get(), &QDialog::accepted, this, [this] {
            const auto urls = m_dialog->selectedUrls();
            if (!urls.isEmpty() && urls.constFirst().isLocalFile()
                && QFileInfo(urls.constFirst().toLocalFile()).isDir())
                Q_EMIT folderSelected(urls.constFirst());
        });
    }
    applyImportDialogPalette(*m_dialog);
    // The parent is a Qt Quick window, not a QWidget. Use the corresponding
    // native transient relationship so the window manager keeps them together.
    if (parent) {
        m_dialog->winId();
        if (auto *window = m_dialog->windowHandle())
            window->setTransientParent(parent);
    }
    m_dialog->show();
    m_dialog->raise();
    m_dialog->activateWindow();
}

TrayController::TrayController(const QIcon &icon, QObject *parent)
    : QObject(parent), m_baseIcon(icon), m_icon(icon)
{
    m_icon.setToolTip(QStringLiteral("Mailove"));
    auto *toggle = m_menu.addAction(QIcon::fromTheme(QStringLiteral("mail-message-new")),
                                    tr("Show / hide Mailove"));
    connect(toggle, &QAction::triggered, this, &TrayController::toggleRequested);
    m_menu.addSeparator();
    auto *quit = m_menu.addAction(QIcon::fromTheme(QStringLiteral("application-exit")), tr("Quit Mailove"));
    connect(quit, &QAction::triggered, this, &TrayController::quitRequested);
    m_icon.setContextMenu(&m_menu);
    connect(&m_icon, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        // Do not handle DoubleClick as well: on X11 a double click can also
        // deliver Trigger, and would otherwise toggle twice.
        if (m_active && reason == QSystemTrayIcon::Trigger)
            Q_EMIT toggleRequested();
    });
    // XEmbed and StatusNotifier hosts can disappear or appear while running.
    // Keep availability current even while disabled for the Settings page.
    m_timer.setInterval(2000);
    connect(&m_timer, &QTimer::timeout, this, &TrayController::refresh);
    refresh();
    m_timer.start();
}

TrayController::~TrayController()
{
    m_timer.stop();
    m_icon.hide();
    m_icon.setContextMenu(nullptr);
    if (m_active)
        qApp->setQuitOnLastWindowClosed(true);
}

void TrayController::setEnabled(bool enabled)
{
    if (m_enabled == enabled)
        return;
    m_enabled = enabled;
    refresh();
    Q_EMIT enabledChanged();
}

void TrayController::setShowUnreadCount(bool enabled)
{
    if (m_showUnreadCount == enabled)
        return;
    m_showUnreadCount = enabled;
    updateIcon();
    Q_EMIT showUnreadCountChanged();
}

void TrayController::setLargeUnreadDigits(bool enabled)
{
    if (m_largeUnreadDigits == enabled)
        return;
    m_largeUnreadDigits = enabled;
    if (m_showUnreadCount)
        updateIcon();
    Q_EMIT largeUnreadDigitsChanged();
}

void TrayController::setUnreadCount(int count)
{
    count = qMax(0, count);
    if (m_unreadCount == count)
        return;
    m_unreadCount = count;
    if (m_showUnreadCount)
        updateIcon();
    Q_EMIT unreadCountChanged();
}

void TrayController::setUnreadBadgeColor(const QString &color)
{
    QColor normalized = QColor::fromString(color);
    if (!normalized.isValid())
        normalized = defaultUnreadBadgeColor();
    normalized = normalized.toRgb();
    normalized.setAlpha(255);
    if (normalized == m_unreadBadgeColor)
        return;
    m_unreadBadgeColor = normalized;
    if (m_showUnreadCount)
        updateIcon();
    Q_EMIT unreadBadgeColorChanged();
}

QColor TrayController::badgeTextColor(const QColor &background)
{
    const QColor rgb = background.isValid() ? background.toRgb() : defaultUnreadBadgeColor();
    const auto linear = [](double channel) {
        return channel <= 0.04045 ? channel / 12.92
                                  : std::pow((channel + 0.055) / 1.055, 2.4);
    };
    const double luminance = 0.2126 * linear(rgb.redF())
                           + 0.7152 * linear(rgb.greenF())
                           + 0.0722 * linear(rgb.blueF());
    // Choose the greater WCAG contrast ratio against the opaque background.
    // This also keeps the original white text and outline on the default red.
    return (luminance + 0.05) / 0.05 >= 1.05 / (luminance + 0.05)
        ? QColor(Qt::black) : QColor(Qt::white);
}

QIcon TrayController::iconWithUnreadCount(const QIcon &base, int count,
                                         const QColor &background, bool largeDigits)
{
    if (base.isNull() || count <= 0)
        return base;
    QColor fill = background.isValid() ? background.toRgb() : defaultUnreadBadgeColor();
    fill.setAlpha(255);
    const QColor foreground = badgeTextColor(fill);
    const QString text = count > 99 ? QStringLiteral("99+") : QString::number(count);
    QIcon result;
    // Render at each common tray size (including HiDPI), not as a tiny
    // pre-rendered bitmap scaled up by the desktop.
    for (const int size : {16, 22, 24, 32, 48, 64}) {
        QPixmap pixmap(size, size);
        pixmap.fill(Qt::transparent);
        QPainter painter(&pixmap);
        painter.setRenderHint(QPainter::Antialiasing);
        base.paint(&painter, QRect(0, 0, size, size));
        QFont font = QApplication::font();
        font.setBold(true);
        font.setPixelSize(qMax(7, qRound(size * (largeDigits ? 0.56 : 0.46))));
        painter.setFont(font);
        const QFontMetrics metrics(font);
        const int height = qMin(size, qMax(qRound(size * (largeDigits ? 0.68 : 0.56)),
                                           metrics.height() + 2));
        const int width = qMin(size, qMax(height, metrics.horizontalAdvance(text) + qMax(3, size / 8)));
        const QRectF badge(size - width + 0.5, size - height + 0.5, width - 1.0, height - 1.0);
        painter.setPen(QPen(foreground, qMax(1.0, size / 32.0)));
        painter.setBrush(fill);
        painter.drawRoundedRect(badge, height / 2.0, height / 2.0);
        painter.setPen(foreground);
        painter.drawText(badge, Qt::AlignCenter, text);
        painter.end();
        result.addPixmap(pixmap);
    }
    return result;
}

void TrayController::updateIcon()
{
    m_icon.setIcon(iconWithUnreadCount(m_baseIcon, m_showUnreadCount ? m_unreadCount : 0,
                                       m_unreadBadgeColor, m_largeUnreadDigits));
    m_icon.setToolTip(m_showUnreadCount
        ? tr("Mailove - %n unread in Inbox", nullptr, m_unreadCount)
        : QStringLiteral("Mailove"));
}

void TrayController::quitApplication()
{
    // QCoreApplication::quit delivers the Quit event synchronously on the GUI
    // thread. A detached composer can veto it, so do not latch the flag.
    QScopedValueRollback<bool> quitting(m_quitting, true);
    QCoreApplication::quit();
}

void TrayController::refresh()
{
    const bool available = QSystemTrayIcon::isSystemTrayAvailable();
    const bool active = m_enabled && available && !m_icon.icon().isNull();
    const bool availabilityDidChange = m_available != available;
    const bool activityChanged = m_active != active;
    m_available = available;
    m_active = active;
    if (activityChanged) {
        m_icon.setVisible(m_active);
        // In tray mode closing a detached composer/log must not quit the
        // hidden main window. The explicit main-window/Tray Quit path still
        // controls shutdown, including the reclaiming guard in QML.
        qApp->setQuitOnLastWindowClosed(!m_active);
        Q_EMIT activeChanged();
    }
    if (availabilityDidChange)
        Q_EMIT availableChanged();
}

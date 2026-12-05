// SPDX-License-Identifier: LGPL-3.0-or-later
#include "desktopintegration.h"

#include <QApplication>
#include <QColor>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QFileSystemModel>
#include <QHeaderView>
#include <QImage>
#include <QPixmap>
#include <QProxyStyle>
#include <QQmlComponent>
#include <QQmlError>
#include <QQmlEngine>
#include <QQuickStyle>
#include <QSettings>
#include <QShortcut>
#include <QTemporaryDir>
#include <QThread>
#include <cstdio>
#include <memory>

namespace
{
int failures = 0;
void check(bool ok, const char *description)
{
    std::printf("%s %s\n", ok ? "ok  :" : "FAIL:", description);
    if (!ok)
        ++failures;
}

QByteArray readFile(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

QPalette testPalette(QPalette palette, const QColor &window)
{
    for (const auto group : {QPalette::Active, QPalette::Inactive}) {
        palette.setColor(group, QPalette::Window, window);
        palette.setColor(group, QPalette::WindowText, QColor(211, 212, 213));
        palette.setColor(group, QPalette::Base, QColor(28, 29, 30));
        palette.setColor(group, QPalette::Text, QColor(231, 232, 233));
        palette.setColor(group, QPalette::Highlight, QColor(71, 72, 73));
        palette.setColor(group, QPalette::HighlightedText, QColor(250, 251, 252));
    }
    return palette;
}

// Emulate a qt6ct proxy whose base style supplies its own palette, just as
// Oxygen/KStyle reads the desktop colors independently of QApplication.
class DefaultPaletteStyle : public QProxyStyle
{
public:
    explicit DefaultPaletteStyle(const QPalette &palette)
        : QProxyStyle(QStringLiteral("Fusion")), m_palette(palette) {}
    QPalette standardPalette() const override { return m_palette; }
private:
    QPalette m_palette;
};

void writeQt6ctConfig(const QString &configPath, const QString &schemePath,
                      const QPalette &palette)
{
    QSettings config(configPath, QSettings::IniFormat);
    config.setValue(QStringLiteral("Appearance/custom_palette"), true);
    config.setValue(QStringLiteral("Appearance/color_scheme_path"), schemePath);
    config.sync();
    QSettings scheme(schemePath, QSettings::IniFormat);
    const auto writeGroup = [&](QPalette::ColorGroup group, const QString &key) {
        QStringList colors;
        // Include only the roles present before Qt 6.6; Accent must be
        // synthesized from Highlight on current Debian/Devuan builds.
        for (int i = 0; i <= int(QPalette::PlaceholderText); ++i)
            colors.append(i == QPalette::NoRole ? QStringLiteral("#000000")
                : palette.color(group, static_cast<QPalette::ColorRole>(i)).name());
        scheme.setValue(QStringLiteral("ColorScheme/") + key, colors);
    };
    writeGroup(QPalette::Active, QStringLiteral("active_colors"));
    writeGroup(QPalette::Inactive, QStringLiteral("inactive_colors"));
    writeGroup(QPalette::Disabled, QStringLiteral("disabled_colors"));
    scheme.sync();
}
bool waitForDirectoryEntry(QFileSystemModel *model, const QString &path,
                           const QString &name, bool expected)
{
    QElapsedTimer timer;
    timer.start();
    do {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 25);
        const auto root = model->index(path);
        if (root.isValid()) {
            bool found = false;
            for (int i = 0; i < model->rowCount(root); ++i) {
                if (model->fileName(model->index(i, 0, root)) == name) {
                    found = true;
                    break;
                }
            }
            if (found == expected)
                return true;
        }
        QThread::msleep(10);
    } while (timer.elapsed() < 3000);
    return false;
}
} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    const auto originalPalette = app.palette();
    const auto originalScheme = app.property("KDE_COLOR_SCHEME_PATH");
    app.setProperty("KDE_COLOR_SCHEME_PATH", QString());
    QTemporaryDir configDir;
    check(configDir.isValid(), "isolated qt6ct test directory");
    if (!configDir.isValid())
        return 1;
    const QString missingConfig = configDir.filePath(QStringLiteral("missing.conf"));
    const QString configPath = configDir.filePath(QStringLiteral("qt6ct.conf"));
    const QString schemePath = configDir.filePath(QStringLiteral("test.colors.conf"));

    {
        QtPaletteBridge disabled(false, missingConfig);
        check(app.property("KDE_COLOR_SCHEME_PATH").toString().isEmpty(),
              "non-qt6ct themes are untouched");
    }
    app.setProperty("KDE_COLOR_SCHEME_PATH", QStringLiteral("/already-configured.colors"));
    {
        QtPaletteBridge native(true, missingConfig);
        check(app.property("KDE_COLOR_SCHEME_PATH").toString() == QStringLiteral("/already-configured.colors"),
              "an existing platform-provided KDE scheme is respected");
    }
    app.setProperty("KDE_COLOR_SCHEME_PATH", QString());
    const QPalette configured = testPalette(originalPalette, QColor(17, 18, 19));
    writeQt6ctConfig(configPath, schemePath, configured);
    QPalette loaded = originalPalette;
    check(QtPaletteBridge::readCustomPalette(configPath, loaded)
          && loaded.color(QPalette::Window) == QColor(17, 18, 19)
          && loaded.color(QPalette::Base) == QColor(28, 29, 30)
          && loaded.color(QPalette::Highlight) == QColor(71, 72, 73),
          "selected qt6ct color file is read independently of the Qt fallback palette");
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    check(loaded.color(QPalette::Accent) == loaded.color(QPalette::Highlight),
          "older 21-role qt6ct palette supplies Accent from Highlight");
#endif
    const QPalette beforeMissing = loaded;
    check(!QtPaletteBridge::readCustomPalette(missingConfig, loaded) && loaded == beforeMissing,
          "missing qt6ct configuration leaves the platform palette intact");
    // Deliberately start with a light Qt palette despite the dark qt6ct file.
    app.setPalette(testPalette(originalPalette, QColor(245, 245, 245)));
    QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
    QQuickStyle::setFallbackStyle(QStringLiteral("Fusion"));
    {
        QtPaletteBridge bridge(true, configPath);
        const QString path = app.property("KDE_COLOR_SCHEME_PATH").toString();
        const auto scheme = readFile(path);
        check(!path.isEmpty() && QFileInfo::exists(path), "qt6ct bridge publishes a temporary scheme");
        check(scheme.contains("[Colors:Window]\nBackgroundNormal=17,18,19\n")
              && scheme.contains("[Colors:View]\nBackgroundNormal=28,29,30\n")
              && scheme.contains("[Colors:Selection]\nBackgroundNormal=71,72,73\n")
              && scheme.contains("[Colors:Window][Inactive]\nBackgroundNormal=17,18,19\n"),
              "temporary scheme preserves active and inactive platform colors");

        // Exercise the real Kirigami plugin rather than only testing the INI
        // generator. Both active/inactive palettes are the same in this test.
        QQmlEngine engine;
        QQmlComponent component(&engine);
        component.setData(R"qml(
import QtQuick
import QtQuick.Controls as QQC2
import org.kde.kirigami as Kirigami
Item {
    Kirigami.Theme.colorSet: Kirigami.Theme.Window
    Kirigami.Theme.inherit: false
    property color windowColor: Kirigami.Theme.backgroundColor
    property color textColor: Kirigami.Theme.textColor
    property color selectionColor: Kirigami.Theme.highlightColor
    QQC2.Label { text: "Palette regression" }
}
)qml", QUrl());
        std::unique_ptr<QObject> item(component.create());
        if (!item) {
            for (const auto &error : component.errors())
                std::fprintf(stderr, "%s\n", qPrintable(error.toString()));
        }
        check(bool(item), "Kirigami palette probe loads");
        if (item) {
            check(item->property("windowColor").value<QColor>() == QColor(17, 18, 19)
                  && item->property("textColor").value<QColor>() == QColor(211, 212, 213)
                  && item->property("selectionColor").value<QColor>() == QColor(71, 72, 73),
                  "Kirigami uses the supplied Qt palette");
        }
        bridge.watch();
        QCoreApplication::processEvents();
        check(app.palette().color(QPalette::Window) == QColor(17, 18, 19),
              "selected qt6ct palette also corrects the light QApplication fallback");
        const QPalette changed = testPalette(originalPalette, QColor(51, 52, 53));
        writeQt6ctConfig(configPath, schemePath, changed);
        app.setPalette(changed);
        QCoreApplication::processEvents();
        const auto changedPath = app.property("KDE_COLOR_SCHEME_PATH").toString();
        check(changedPath != path && readFile(changedPath).contains("[Colors:Window]\nBackgroundNormal=51,52,53\n"),
              "palette changes publish a fresh scheme");
        if (item)
            check(item->property("windowColor").value<QColor>() == QColor(51, 52, 53),
                  "existing Kirigami items pick up a new palette");
    }
    app.setProperty("KDE_COLOR_SCHEME_PATH", QString());
    // Reproduce qt6ct Default with a dark widget style, a stale custom file
    // and a light application palette. The inactive file must be ignored.
    {
        QSettings config(configPath, QSettings::IniFormat);
        config.setValue(QStringLiteral("Appearance/custom_palette"), false);
        config.sync();
    }
    const QPalette stylePalette = testPalette(originalPalette, QColor(35, 36, 37));
    app.setStyle(new DefaultPaletteStyle(stylePalette));
    app.setPalette(testPalette(originalPalette, QColor(245, 245, 245)));
    {
        QtPaletteBridge bridge(true, configPath);
        const QString path = app.property("KDE_COLOR_SCHEME_PATH").toString();
        check(readFile(path).contains("[Colors:Window]\nBackgroundNormal=35,36,37\n"),
              "qt6ct Default uses the widget style's standard palette, not the light Qt fallback or stale custom file");
        bridge.watch();
        QCoreApplication::processEvents();
        check(app.palette().color(QPalette::Window) == QColor(35, 36, 37),
              "qt6ct Default also applies the style palette to QApplication");
        check(bridge.diagnostics().contains(QStringLiteral("source=style-default")),
              "diagnostics identify the default style palette source");
    }
    app.setProperty("KDE_COLOR_SCHEME_PATH", originalScheme);
    app.setStyle(QStringLiteral("Fusion"));
    app.setPalette(originalPalette);

    // Check the actual widget picker, not just the Qt Quick theme bridge.
    {
        QTemporaryDir directory;
        QDir root(directory.path());
        check(directory.isValid() && root.mkdir(QStringLiteral("visible"))
              && root.mkdir(QStringLiteral(".thunderbird")), "isolated import directories");
        auto dark = testPalette(originalPalette, QColor(35, 36, 37));
        dark.setColor(QPalette::Button, QColor(42, 43, 44));
        dark.setColor(QPalette::ButtonText, QColor(230, 231, 232));
        app.setPalette(dark);
        auto picker = ImportFolderPicker::createDialog();
        check(picker->testOption(QFileDialog::DontUseNativeDialog)
              && picker->fileMode() == QFileDialog::Directory
              && picker->testOption(QFileDialog::ShowDirsOnly),
              "mbox picker is a widget directory dialog");
        const auto headers = picker->findChildren<QHeaderView *>();
        bool correctColors = !headers.isEmpty();
        for (auto *header : headers) {
            correctColors = correctColors
                && header->palette().color(QPalette::Active, QPalette::Button) == QColor(42, 43, 44)
                && header->palette().color(QPalette::Active, QPalette::ButtonText) == QColor(230, 231, 232);
        }
        check(picker->palette().color(QPalette::Active, QPalette::Window) == QColor(35, 36, 37)
              && correctColors, "import dialog and headers inherit matching dark palette roles");
        picker->setDirectory(directory.path());
        auto *model = picker->findChild<QFileSystemModel *>();
        check(model && waitForDirectoryEntry(model, directory.path(), QStringLiteral("visible"), true)
              && waitForDirectoryEntry(model, directory.path(), QStringLiteral(".thunderbird"), true),
              "hidden import directories are listed by default");
        QShortcut *toggle = nullptr;
        for (auto *shortcut : picker->findChildren<QShortcut *>()) {
            if (shortcut->key() == QKeySequence(QStringLiteral("Ctrl+H"))) {
                toggle = shortcut;
                break;
            }
        }
        check(toggle != nullptr, "import picker provides Ctrl+H");
        if (toggle && model) {
            QMetaObject::invokeMethod(toggle, "activated", Qt::DirectConnection);
            check(!picker->filter().testFlag(QDir::Hidden)
                  && waitForDirectoryEntry(model, directory.path(), QStringLiteral(".thunderbird"), false),
                  "Ctrl+H hides dot-directories");
            QMetaObject::invokeMethod(toggle, "activated", Qt::DirectConnection);
            check(picker->filter().testFlag(QDir::Hidden)
                  && waitForDirectoryEntry(model, directory.path(), QStringLiteral(".thunderbird"), true),
                  "Ctrl+H shows dot-directories again");
        }
        picker.reset();
        app.setPalette(originalPalette);
    }

    // Entirely synthetic themes: no assumptions about an installed desktop
    // or theme. Verify both name and inheritance precedence before fallback.
    {
        QTemporaryDir directory;
        const QString prefix = directory.filePath(QStringLiteral("custom-prefix"));
        const QString icons = QDir(prefix).filePath(QStringLiteral("share/icons"));
        const QString bin = QDir(prefix).filePath(QStringLiteral("bin"));
        check(directory.isValid() && QDir().mkpath(bin), "isolated icon prefix");
        const auto makeTheme = [&](const QString &theme, const QString &parent) {
            const QString root = QDir(icons).filePath(theme);
            const bool made = QDir().mkpath(QDir(root).filePath(QStringLiteral("22x22/actions")))
                && QDir().mkpath(QDir(root).filePath(QStringLiteral("48x48/actions")));
            QSettings index(QDir(root).filePath(QStringLiteral("index.theme")), QSettings::IniFormat);
            index.setValue(QStringLiteral("Icon Theme/Name"), theme);
            index.setValue(QStringLiteral("Icon Theme/Inherits"), parent);
            index.setValue(QStringLiteral("Icon Theme/Directories"),
                           QStringList{QStringLiteral("22x22/actions"), QStringLiteral("48x48/actions")});
            for (const auto &size : {22, 48}) {
                const QString key = QStringLiteral("%1x%1/actions/").arg(size);
                index.setValue(key + QStringLiteral("Size"), size);
                index.setValue(key + QStringLiteral("Type"), QStringLiteral("Fixed"));
            }
            index.sync();
            return made && index.status() == QSettings::NoError;
        };
        check(makeTheme(QStringLiteral("selected"), QStringLiteral("parent"))
              && makeTheme(QStringLiteral("parent"), QStringLiteral("selected"))
              && makeTheme(QStringLiteral("fallback"), QString()), "icon themes with cyclic inheritance");
        const auto makeIcon = [&](const QString &theme, const QString &name, int size, Qt::GlobalColor color) {
            const QString file = QDir(icons).filePath(QStringLiteral("%1/%2x%2/actions/%3.png")
                                                        .arg(theme).arg(size).arg(name));
            QPixmap image(size, size);
            image.fill(color);
            check(image.save(file), "write synthetic icon");
            return file;
        };
        const QString alternate = makeIcon(QStringLiteral("selected"), QStringLiteral("configure"), 22, Qt::red);
        makeIcon(QStringLiteral("selected"), QStringLiteral("configure"), 48, Qt::green);
        makeIcon(QStringLiteral("parent"), QStringLiteral("settings-configure"), 22, Qt::blue);
        const QString inherited = makeIcon(QStringLiteral("parent"), QStringLiteral("text-x-log"), 22, Qt::yellow);
        makeIcon(QStringLiteral("fallback"), QStringLiteral("settings-configure"), 22, Qt::black);
        const QStringList names{QStringLiteral("settings-configure"), QStringLiteral("configure")};
        check(ThemeIcons::findIconFile(QStringLiteral("selected"), {icons}, names, 22) == alternate,
              "selected-theme alternative beats inherited modern name and chooses the requested size");
        check(ThemeIcons::findIconFile(QStringLiteral("selected"), {icons},
                    {QStringLiteral("view-list-text"), QStringLiteral("text-x-log")}, 22) == inherited,
              "inherited-theme alternatives are supported");
        check(ThemeIcons::findIconFile(QStringLiteral("selected"), {icons},
                    {QStringLiteral("missing")}, 22).isEmpty(), "inheritance cycles terminate without guessing");
        const QByteArray oldPath = qgetenv("PATH");
        const bool hadPath = qEnvironmentVariableIsSet("PATH");
        qputenv("PATH", QFile::encodeName(bin) + QDir::listSeparator().toLatin1() + oldPath);
        check(ThemeIcons::searchPaths().contains(icons), "nonstandard installation prefixes discovered from PATH");
        if (hadPath)
            qputenv("PATH", oldPath);
        else
            qunsetenv("PATH");

        const auto oldRoots = QIcon::themeSearchPaths();
        const auto oldTheme = QIcon::themeName();
        const auto oldFallback = QIcon::fallbackThemeName();
        QIcon::setThemeSearchPaths({icons});
        QIcon::setThemeName(QStringLiteral("selected"));
        QIcon::setFallbackThemeName(QStringLiteral("fallback"));
        ThemeIcons resolver;
        const auto resolved = resolver.resolve(names, 22);
        check(resolved.value(QStringLiteral("name")).toString().isEmpty()
              && resolved.value(QStringLiteral("source")).toUrl().toLocalFile() == alternate,
              "toolbar receives the exact theme asset rather than an implicit fallback");
        const auto readable = resolver.visibleIcon(QStringLiteral("settings-configure"), 22,
                                                    Qt::white, Qt::black);
        check(readable.value(QStringLiteral("source")).toUrl().toLocalFile() == alternate,
              "readable colored selected-theme artwork is retained");
        const QString identity = makeIcon(QStringLiteral("selected"), QStringLiteral("identity"), 22, Qt::black);
        makeIcon(QStringLiteral("parent"), QStringLiteral("user-identity"), 22, Qt::yellow);
        const auto darkIcon = resolver.visibleIcon(QStringLiteral("user-identity"), 22, Qt::white, Qt::black);
        const auto corrected = darkIcon.value(QStringLiteral("source")).toUrl().toLocalFile();
        const QImage correctedImage(corrected);
        check(!correctedImage.isNull() && corrected != identity
              && correctedImage.pixelColor(0, 0) == QColor(Qt::white),
              "legacy account icon wins and is corrected for dark palette");
        check(resolver.visibleIcon(QStringLiteral("user-identity"), 22, Qt::white, Qt::black) == darkIcon,
              "repeated icon resolution reuses the rendered file");
        const auto lightIcon = resolver.visibleIcon(QStringLiteral("user-identity"), 22, Qt::black, Qt::white);
        check(lightIcon.value(QStringLiteral("source")).toUrl().toLocalFile() == identity,
              "light palette preserves the original dark theme icon");
        QImage glyph(3, 3, QImage::Format_ARGB32);
        glyph.fill(Qt::transparent);
        glyph.setPixelColor(1, 1, Qt::black);
        glyph.setPixelColor(1, 2, QColor(0, 0, 0, 128));
        const auto contrasted = ThemeIcons::ensureContrast(glyph, QColor(Qt::white), QColor(Qt::black));
        check(contrasted.pixelColor(1, 1) == QColor(Qt::white)
              && contrasted.pixelColor(1, 2) == QColor(255, 255, 255, 128)
              && contrasted.pixelColor(0, 0).alpha() == 0,
              "contrast correction preserves transparency and antialiasing");
        check(ThemeIcons::ensureContrast(glyph, QColor(Qt::black), QColor(Qt::white)) == glyph,
              "already readable glyph is unchanged");
        QImage pale(2, 2, QImage::Format_ARGB32);
        pale.fill(Qt::white);
        check(ThemeIcons::ensureContrast(pale, QColor(Qt::black), QColor(Qt::white)).pixelColor(0, 0) == QColor(Qt::black),
              "light-on-light artwork also gets corrected");
        QIcon::setThemeName(oldTheme);
        QIcon::setFallbackThemeName(oldFallback);
        QIcon::setThemeSearchPaths(oldRoots);
    }

    QPixmap pixmap(32, 32);
    pixmap.fill(Qt::blue);
    const QIcon base(pixmap);
    check(TrayController::iconWithUnreadCount(base, 0).cacheKey() == base.cacheKey(),
          "zero unread leaves the original tray icon intact");
    const QIcon badged = TrayController::iconWithUnreadCount(base, 12);
    check(!badged.isNull() && badged.cacheKey() != base.cacheKey()
          && badged.pixmap(32, 32).toImage() != base.pixmap(32, 32).toImage(),
          "positive unread count draws a badge on the tray icon");
    check(!TrayController::iconWithUnreadCount(base, 1000).pixmap(16, 16).isNull(),
          "large unread count renders at the smallest tray size");
    const QImage normalDigits = TrayController::iconWithUnreadCount(base, 12)
                                    .pixmap(64, 64).toImage();
    const QImage largeDigits = TrayController::iconWithUnreadCount(
        base, 12, TrayController::defaultUnreadBadgeColor(), true).pixmap(64, 64).toImage();
    const auto whitePixelCount = [](const QImage &image) {
        int count = 0;
        for (int y = 0; y < image.height(); ++y)
            for (int x = 0; x < image.width(); ++x)
                if (image.pixelColor(x, y) == QColor(Qt::white))
                    ++count;
        return count;
    };
    check(largeDigits != normalDigits && whitePixelCount(largeDigits) > whitePixelCount(normalDigits),
          "larger unread digits render a larger glyph");
    const QColor bright(QStringLiteral("#ffff00"));
    const QColor dark(QStringLiteral("#004400"));
    const auto containsColor = [](const QImage &image, const QColor &color) {
        for (int y = 0; y < image.height(); ++y)
            for (int x = 0; x < image.width(); ++x)
                if (image.pixelColor(x, y) == color)
                    return true;
        return false;
    };
    check(TrayController::badgeTextColor(bright) == QColor(Qt::black)
          && TrayController::badgeTextColor(dark) == QColor(Qt::white)
          && TrayController::badgeTextColor(TrayController::defaultUnreadBadgeColor()) == QColor(Qt::white),
          "badge foreground uses the better contrast on light and dark colors");
    const QImage lightBadge = TrayController::iconWithUnreadCount(base, 12, bright).pixmap(64, 64).toImage();
    const QImage darkBadge = TrayController::iconWithUnreadCount(base, 12, dark).pixmap(64, 64).toImage();
    check(containsColor(lightBadge, bright) && containsColor(lightBadge, QColor(Qt::black)),
          "light custom badge renders the selected fill and dark foreground");
    check(containsColor(darkBadge, dark) && containsColor(darkBadge, QColor(Qt::white)),
          "dark custom badge renders the selected fill and light foreground");
    check(TrayController::iconWithUnreadCount(base, 0, bright).cacheKey() == base.cacheKey(),
          "custom badge color does not affect the unbadged icon");
    {
        TrayController tray{base};
        check(!tray.enabled() && !tray.active(), "tray is disabled by default");
        check(!tray.largeUnreadDigits(), "larger unread digits are opt-in");
        check(!tray.showUnreadCount() && tray.unreadCount() == 0, "unread badge is opt-in");
        tray.setShowUnreadCount(true);
        tray.setUnreadCount(12);
        check(tray.showUnreadCount() && tray.unreadCount() == 12, "badge accepts live unread updates");
        check(tray.unreadBadgeColor() == QStringLiteral("#b91c1c"), "badge defaults to the original red");
        int changes = 0;
        QObject::connect(&tray, &TrayController::unreadBadgeColorChanged, &tray, [&changes] { ++changes; });
        int largeDigitChanges = 0;
        QObject::connect(&tray, &TrayController::largeUnreadDigitsChanged,
                         &tray, [&largeDigitChanges] { ++largeDigitChanges; });
        tray.setLargeUnreadDigits(true);
        check(tray.largeUnreadDigits() && largeDigitChanges == 1,
              "larger unread digits can be enabled and notify the UI");
        tray.setLargeUnreadDigits(true);
        check(largeDigitChanges == 1, "unchanged large digit setting does not notify twice");
        tray.setUnreadBadgeColor(QStringLiteral("#80ffff00"));
        check(tray.unreadBadgeColor() == QStringLiteral("#ffff00") && changes == 1,
              "custom badge color is normalized to opaque RGB and notifies the UI");
        tray.setUnreadBadgeColor(QStringLiteral("#FFFF00"));
        check(changes == 1, "equivalent badge colors do not trigger another update");
        tray.setUnreadBadgeColor(QStringLiteral("invalid-color"));
        check(tray.unreadBadgeColor() == QStringLiteral("#b91c1c") && changes == 2,
              "invalid badge color restores the original red");
        tray.setUnreadBadgeColor(QStringLiteral("#004400"));
        tray.setUnreadBadgeColor(QString());
        check(tray.unreadBadgeColor() == QStringLiteral("#b91c1c") && changes == 4,
              "resetting the badge restores the original red");
        tray.setUnreadCount(-1);
        check(tray.unreadCount() == 0, "negative unread count is clamped to zero");
        tray.setEnabled(true);
        check(tray.enabled() && tray.active() == tray.available(),
              "tray activation requires a native host and a usable icon");
        if (!tray.available())
            check(app.quitOnLastWindowClosed(), "without a tray host normal quitting remains enabled");
        tray.setEnabled(false);
        check(!tray.active() && app.quitOnLastWindowClosed(), "disabling tray restores normal quitting");
    }
    return failures == 0 ? 0 : 1;
}

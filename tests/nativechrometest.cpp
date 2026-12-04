// SPDX-License-Identifier: LGPL-3.0-or-later
#include "nativechrome.h"

#include <QApplication>
#include <QImage>
#include <QPainter>
#include <QProxyStyle>
#include <QQuickStyle>
#include <QStyleOption>
#include <QThread>
#include <cstdio>

namespace
{
int failures = 0;
void check(bool ok, const char *description)
{
    std::printf("%s %s\n", ok ? "ok  :" : "FAIL:", description);
    if (!ok)
        ++failures;
}

class ProbeStyle : public QProxyStyle
{
public:
    ProbeStyle() : QProxyStyle(QStringLiteral("Fusion")) {}
    mutable int framePaints = 0;
    mutable int headerPaints = 0;
    mutable bool guiThread = true;
    mutable QStyleOptionTabWidgetFrame lastFrame;
    mutable QStyleOptionHeader lastHeader;

    int pixelMetric(PixelMetric metric, const QStyleOption *option = nullptr,
                    const QWidget *widget = nullptr) const override
    {
        switch (metric) {
        case PM_DefaultFrameWidth: return 3;
        case PM_TabBarTabOverlap: return 4;
        case PM_TabBarTabHSpace: return 22;
        case PM_TabBarTabVSpace: return 12;
        default: return QProxyStyle::pixelMetric(metric, option, widget);
        }
    }

    QRect subElementRect(SubElement element, const QStyleOption *option,
                         const QWidget *widget = nullptr) const override
    {
        if (const auto *tab = qstyleoption_cast<const QStyleOptionTabWidgetFrame *>(option)) {
            if (element == SE_TabWidgetTabPane)
                return option->rect.adjusted(0, tab->tabBarSize.height() - 3, 0, 0);
            if (element == SE_TabWidgetTabContents)
                return option->rect.adjusted(3, tab->tabBarSize.height(), -3, -3);
        }
        return QProxyStyle::subElementRect(element, option, widget);
    }

    void drawPrimitive(PrimitiveElement element, const QStyleOption *option,
                       QPainter *painter, const QWidget *widget = nullptr) const override
    {
        if (element == PE_FrameTabWidget) {
            if (const auto *frame = qstyleoption_cast<const QStyleOptionTabWidgetFrame *>(option)) {
                ++framePaints;
                lastFrame = *frame;
                guiThread &= QThread::currentThread() == qApp->thread();
                painter->fillRect(frame->rect, QColor(11, 99, 170));
                return;
            }
        }
        QProxyStyle::drawPrimitive(element, option, painter, widget);
    }

    void drawControl(ControlElement element, const QStyleOption *option,
                     QPainter *painter, const QWidget *widget = nullptr) const override
    {
        if (element == CE_HeaderSection) {
            if (const auto *header = qstyleoption_cast<const QStyleOptionHeader *>(option)) {
                ++headerPaints;
                lastHeader = *header;
                guiThread &= QThread::currentThread() == qApp->thread();
                painter->fillRect(header->rect, QColor(33, 155, 88));
                return;
            }
        }
        QProxyStyle::drawControl(element, option, painter, widget);
    }
};

class TestChrome : public NativeChrome
{
public:
    using NativeChrome::updatePolish;
    QImage render()
    {
        updatePolish();
        QImage image(QSize(qRound(width()), qRound(height())), QImage::Format_ARGB32_Premultiplied);
        image.fill(Qt::transparent);
        QPainter painter(&image);
        paint(&painter);
        painter.end();
        return image;
    }
};
} // namespace

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
    auto *style = new ProbeStyle;
    QApplication::setStyle(style);

    TestChrome frame;
    frame.setWidth(320);
    frame.setHeight(200);
    frame.setTabBarRect(QRectF(3, 0, 240, 32));
    frame.setSelectedTabRect(QRectF(83, 0, 80, 32));
    check(frame.widgetStyle(), "the desktop Quick style uses widget chrome");
    check(frame.frameWidth() == 3 && frame.tabOverlap() == 4
          && frame.tabHorizontalPadding() == 11 && frame.tabVerticalPadding() == 6,
          "tab metrics come from the selected QStyle");
    check(frame.contentsRect() == QRectF(3, 32, 314, 165),
          "pane layout uses SE_TabWidgetTabContents");
    const QImage rendered = frame.render();
    check(style->framePaints > 0 && style->lastFrame.shape == QTabBar::RoundedNorth
          && style->lastFrame.tabBarRect == QRect(3, 0, 240, 32)
          && style->lastFrame.selectedTabRect == QRect(83, 0, 80, 32)
          && style->lastFrame.rect == QRect(0, 29, 320, 171),
          "the style receives the actual tab bar, selected tab and pane geometry");
    check(rendered.pixelColor(10, 40) == QColor(11, 99, 170)
          && rendered.pixelColor(10, 10).alpha() == 0,
          "the style's frame pixels reach the Quick scene without painting over tabs");
    frame.setSelectedTabRect(QRectF(223, 0, 80, 32));
    frame.render();
    check(style->lastFrame.selectedTabRect == QRect(223, 0, 20, 32),
          "selected geometry is clipped to the visible tab bar");

    TestChrome header;
    header.setPart(NativeChrome::HeaderSection);
    header.setWidth(160);
    header.setHeight(28);
    header.setSectionCount(3);
    header.setSectionIndex(1);
    header.setHovered(true);
    header.setPressed(true);
    const QImage headerImage = header.render();
    check(style->headerPaints > 0 && style->lastHeader.position == QStyleOptionHeader::Middle
          && style->lastHeader.state.testFlag(QStyle::State_MouseOver)
          && style->lastHeader.state.testFlag(QStyle::State_Sunken)
          && headerImage.pixelColor(20, 10) == QColor(33, 155, 88),
          "header rendering and interaction state are delegated to QStyle");

    QPalette palette = QApplication::palette();
    palette.setColor(QPalette::ButtonText, QColor(236, 201, 111));
    QApplication::setPalette(palette);
    app.processEvents();
    header.render();
    check(header.headerTextColor() == QColor(236, 201, 111)
          && style->lastHeader.palette.color(QPalette::ButtonText) == header.headerTextColor(),
          "a changed application palette reaches the painted header and text");
    check(style->guiThread, "all QStyle painting happens on the GUI thread");
    return failures == 0 ? 0 : 1;
}

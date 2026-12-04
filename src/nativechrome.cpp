// SPDX-License-Identifier: LGPL-3.0-or-later
#include "nativechrome.h"

#include <QApplication>
#include <QEvent>
#include <QPainter>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QScreen>
#include <QStyle>
#include <QStyleOption>
#include <QTimer>
#include <QtMath>
#include <utility>

NativeChrome::NativeChrome(QQuickItem *parent)
    : QQuickPaintedItem(parent)
{
    setFillColor(Qt::transparent);
    setAcceptedMouseButtons(Qt::NoButton);
    qApp->installEventFilter(this);
    watchStyle();
    connect(this, &QQuickItem::visibleChanged, this, [this] {
        if (!isVisible()) {
            m_image = QImage();
            update();
        } else {
            polish();
        }
    });
    connect(this, &QQuickItem::enabledChanged, this, [this] { polish(); });
    connect(this, &QQuickItem::windowChanged, this, [this](QQuickWindow *win) {
        disconnect(m_activeConnection);
        disconnect(m_screenConnection);
        if (win) {
            m_activeConnection = connect(win, &QWindow::activeChanged, this,
                                         [this] { scheduleThemeRefresh(); });
            m_screenConnection = connect(win, &QWindow::screenChanged, this,
                                         [this] { scheduleThemeRefresh(); });
        }
        scheduleThemeRefresh();
    });
    polish();
}

bool NativeChrome::widgetStyle() const
{
    // Do not mix widget chrome into an explicitly chosen Quick Controls
    // style (Material, Fusion, etc.). Its own TabButton remains authoritative.
    return QQuickStyle::name() == QLatin1String("org.kde.desktop");
}

void NativeChrome::setPart(Part part)
{
    if (m_part == part)
        return;
    m_part = part;
    Q_EMIT partChanged();
    polish();
}

void NativeChrome::setTabBarRect(const QRectF &rect)
{
    if (m_tabBarRect == rect)
        return;
    m_tabBarRect = rect;
    Q_EMIT tabBarRectChanged();
    Q_EMIT contentsRectChanged();
    polish();
}

void NativeChrome::setSelectedTabRect(const QRectF &rect)
{
    if (m_selectedTabRect == rect)
        return;
    m_selectedTabRect = rect;
    Q_EMIT selectedTabRectChanged();
    Q_EMIT contentsRectChanged();
    polish();
}

void NativeChrome::setHovered(bool hovered)
{
    if (m_hovered == hovered)
        return;
    m_hovered = hovered;
    Q_EMIT hoveredChanged();
    polish();
}

void NativeChrome::setPressed(bool pressed)
{
    if (m_pressed == pressed)
        return;
    m_pressed = pressed;
    Q_EMIT pressedChanged();
    polish();
}

void NativeChrome::setSectionIndex(int index)
{
    if (m_sectionIndex == index)
        return;
    m_sectionIndex = index;
    Q_EMIT sectionIndexChanged();
    polish();
}

void NativeChrome::setSectionCount(int count)
{
    if (m_sectionCount == count)
        return;
    m_sectionCount = count;
    Q_EMIT sectionCountChanged();
    polish();
}

void NativeChrome::initOption(QStyleOption &option) const
{
    option.rect = QRect(QPoint(), QSize(qMax(0, qRound(width())), qMax(0, qRound(height()))));
    option.palette = QApplication::palette();
    option.fontMetrics = QFontMetrics(QApplication::font());
    option.direction = QApplication::layoutDirection();
    const bool active = !window() || window()->isActive();
    option.state = isEnabled() ? QStyle::State_Enabled : QStyle::State_None;
    if (active)
        option.state |= QStyle::State_Active;
    option.palette.setCurrentColorGroup(!isEnabled() ? QPalette::Disabled
                                                   : active ? QPalette::Active : QPalette::Inactive);
}

QStyleOptionTabWidgetFrame NativeChrome::frameOption() const
{
    QStyleOptionTabWidgetFrame option;
    initOption(option);
    option.shape = QTabBar::RoundedNorth;
    option.lineWidth = qMax(0, QApplication::style()->pixelMetric(QStyle::PM_DefaultFrameWidth, &option));
    option.midLineWidth = 0;
    option.tabBarRect = m_tabBarRect.toAlignedRect();
    option.tabBarSize = option.tabBarRect.size();
    option.selectedTabRect = m_selectedTabRect.intersected(m_tabBarRect).toAlignedRect();
    option.leftCornerWidgetSize = QSize(0, 0);
    option.rightCornerWidgetSize = QSize(0, 0);
    return option;
}

QRectF NativeChrome::contentsRect() const
{
    auto option = frameOption();
    if (!widgetStyle() || m_tabBarRect.isEmpty())
        return QRectF(option.rect);
    const QRect contents = QApplication::style()->subElementRect(QStyle::SE_TabWidgetTabContents, &option);
    return QRectF(contents.intersected(option.rect));
}

int NativeChrome::frameWidth() const
{
    return widgetStyle() ? frameOption().lineWidth : 0;
}

int NativeChrome::tabOverlap() const
{
    QStyleOptionTab option;
    initOption(option);
    option.shape = QTabBar::RoundedNorth;
    return widgetStyle() ? qMax(0, QApplication::style()->pixelMetric(QStyle::PM_TabBarTabOverlap, &option)) : 0;
}

int NativeChrome::tabHorizontalPadding() const
{
    QStyleOptionTab option;
    initOption(option);
    option.shape = QTabBar::RoundedNorth;
    return qMax(0, QApplication::style()->pixelMetric(QStyle::PM_TabBarTabHSpace, &option)) / 2;
}

int NativeChrome::tabVerticalPadding() const
{
    QStyleOptionTab option;
    initOption(option);
    option.shape = QTabBar::RoundedNorth;
    return qMax(0, QApplication::style()->pixelMetric(QStyle::PM_TabBarTabVSpace, &option)) / 2;
}

QColor NativeChrome::headerTextColor() const
{
    QStyleOptionHeader option;
    initOption(option);
    return option.palette.color(QPalette::ButtonText);
}

void NativeChrome::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry)
{
    QQuickPaintedItem::geometryChange(newGeometry, oldGeometry);
    if (newGeometry.size() != oldGeometry.size()) {
        Q_EMIT contentsRectChanged();
        polish();
    }
}

void NativeChrome::watchStyle()
{
    disconnect(m_styleConnection);
    // QApplication can replace a style without sending a palette event, and
    // StyleChange is primarily delivered to QWidget instances. Watch its
    // lifetime too, as the desktop Quick style itself does.
    if (QStyle *style = QApplication::style()) {
        m_styleConnection = connect(style, &QObject::destroyed, this,
                                    [this] { scheduleThemeRefresh(); });
    }
}

void NativeChrome::scheduleThemeRefresh()
{
    if (m_refreshPending)
        return;
    m_refreshPending = true;
    // Deliver after the platform/theme has finished applying the new palette
    // or style. Coalesce the many StyleChange events sent to Qt widgets.
    QTimer::singleShot(0, this, [this] {
        m_refreshPending = false;
        watchStyle();
        Q_EMIT metricsChanged();
        Q_EMIT contentsRectChanged();
        polish();
    });
}

bool NativeChrome::eventFilter(QObject *watched, QEvent *event)
{
    switch (event->type()) {
    case QEvent::ApplicationPaletteChange:
    case QEvent::ApplicationFontChange:
    case QEvent::StyleChange:
    case QEvent::ThemeChange:
        scheduleThemeRefresh();
        break;
#if QT_VERSION >= QT_VERSION_CHECK(6, 6, 0)
    case QEvent::DevicePixelRatioChange:
        if (watched == window())
            polish();
        break;
#endif
    default:
        break;
    }
    return QQuickPaintedItem::eventFilter(watched, event);
}

void NativeChrome::updatePolish()
{
    if (!isVisible() || !widgetStyle() || width() < 1 || height() < 1) {
        m_image = QImage();
        update();
        return;
    }
    const qreal dpr = window() ? window()->effectiveDevicePixelRatio() : qApp->devicePixelRatio();
    QImage image(QSize(qCeil(width() * dpr), qCeil(height() * dpr)), QImage::Format_ARGB32_Premultiplied);
    if (image.isNull()) {
        m_image = QImage();
        update();
        return;
    }
    image.setDevicePixelRatio(dpr);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    QStyle *style = QApplication::style();
    if (m_part == TabPane && !m_tabBarRect.isEmpty()) {
        // Same option and subelement as QTabWidget::paintEvent. In particular
        // the selected tab rectangle is in the pane's coordinate system, not
        // in the TabButton's local coordinates.
        auto option = frameOption();
        option.rect = style->subElementRect(QStyle::SE_TabWidgetTabPane, &option);
        if (!option.rect.isEmpty())
            style->drawPrimitive(QStyle::PE_FrameTabWidget, &option, &painter);
    } else if (m_part == HeaderSection) {
        QStyleOptionHeader option;
        initOption(option);
        option.orientation = Qt::Horizontal;
        option.section = m_sectionIndex;
        option.position = m_sectionCount <= 1 ? QStyleOptionHeader::OnlyOneSection
            : m_sectionIndex == 0 ? QStyleOptionHeader::Beginning
            : m_sectionIndex == m_sectionCount - 1 ? QStyleOptionHeader::End
            : QStyleOptionHeader::Middle;
        option.state |= QStyle::State_Horizontal;
        option.state |= m_pressed ? QStyle::State_Sunken : QStyle::State_Raised;
        if (m_hovered)
            option.state |= QStyle::State_MouseOver;
        style->drawControl(QStyle::CE_HeaderSection, &option, &painter);
    }
    painter.end();
    m_image = std::move(image);
    update();
}

void NativeChrome::paint(QPainter *painter)
{
    // No QApplication/QStyle access here: this may be the render thread.
    if (!m_image.isNull())
        painter->drawImage(QPointF(), m_image);
}

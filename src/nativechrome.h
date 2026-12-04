// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <QColor>
#include <QImage>
#include <QMetaObject>
#include <QQuickPaintedItem>
#include <QRectF>

class QStyleOption;
class QStyleOptionTabWidgetFrame;

// The pieces missing from the desktop Qt Quick style: a real QStyle tab pane
// and native header sections. Interaction and text stay in the QML controls.
// Render the style into an image during polish, on the GUI thread; a scene
// graph render thread must never call into QApplication's widget style.
class NativeChrome : public QQuickPaintedItem
{
    Q_OBJECT
    Q_PROPERTY(Part part READ part WRITE setPart NOTIFY partChanged)
    Q_PROPERTY(bool widgetStyle READ widgetStyle CONSTANT)
    Q_PROPERTY(QRectF tabBarRect READ tabBarRect WRITE setTabBarRect NOTIFY tabBarRectChanged)
    Q_PROPERTY(QRectF selectedTabRect READ selectedTabRect WRITE setSelectedTabRect NOTIFY selectedTabRectChanged)
    Q_PROPERTY(QRectF contentsRect READ contentsRect NOTIFY contentsRectChanged)
    Q_PROPERTY(int frameWidth READ frameWidth NOTIFY metricsChanged)
    Q_PROPERTY(int tabOverlap READ tabOverlap NOTIFY metricsChanged)
    Q_PROPERTY(int tabHorizontalPadding READ tabHorizontalPadding NOTIFY metricsChanged)
    Q_PROPERTY(int tabVerticalPadding READ tabVerticalPadding NOTIFY metricsChanged)
    Q_PROPERTY(QColor headerTextColor READ headerTextColor NOTIFY metricsChanged)
    Q_PROPERTY(bool hovered READ hovered WRITE setHovered NOTIFY hoveredChanged)
    Q_PROPERTY(bool pressed READ pressed WRITE setPressed NOTIFY pressedChanged)
    Q_PROPERTY(int sectionIndex READ sectionIndex WRITE setSectionIndex NOTIFY sectionIndexChanged)
    Q_PROPERTY(int sectionCount READ sectionCount WRITE setSectionCount NOTIFY sectionCountChanged)

public:
    enum Part { TabPane, HeaderSection };
    Q_ENUM(Part)
    explicit NativeChrome(QQuickItem *parent = nullptr);

    Part part() const { return m_part; }
    void setPart(Part part);
    bool widgetStyle() const;
    QRectF tabBarRect() const { return m_tabBarRect; }
    void setTabBarRect(const QRectF &rect);
    QRectF selectedTabRect() const { return m_selectedTabRect; }
    void setSelectedTabRect(const QRectF &rect);
    QRectF contentsRect() const;
    int frameWidth() const;
    int tabOverlap() const;
    int tabHorizontalPadding() const;
    int tabVerticalPadding() const;
    QColor headerTextColor() const;
    bool hovered() const { return m_hovered; }
    void setHovered(bool hovered);
    bool pressed() const { return m_pressed; }
    void setPressed(bool pressed);
    int sectionIndex() const { return m_sectionIndex; }
    void setSectionIndex(int index);
    int sectionCount() const { return m_sectionCount; }
    void setSectionCount(int count);

    void paint(QPainter *painter) override;

Q_SIGNALS:
    void partChanged();
    void tabBarRectChanged();
    void selectedTabRectChanged();
    void contentsRectChanged();
    void metricsChanged();
    void hoveredChanged();
    void pressedChanged();
    void sectionIndexChanged();
    void sectionCountChanged();

protected:
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;
    void updatePolish() override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void initOption(QStyleOption &option) const;
    QStyleOptionTabWidgetFrame frameOption() const;
    void watchStyle();
    void scheduleThemeRefresh();
    Part m_part = TabPane;
    QRectF m_tabBarRect;
    QRectF m_selectedTabRect;
    QImage m_image;
    bool m_hovered = false;
    bool m_pressed = false;
    int m_sectionIndex = 0;
    int m_sectionCount = 1;
    bool m_refreshPending = false;
    QMetaObject::Connection m_styleConnection;
    QMetaObject::Connection m_activeConnection;
    QMetaObject::Connection m_screenConnection;
};

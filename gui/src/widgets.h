#pragma once

#include <QFrame>
#include <QPlainTextEdit>
#include <QStyledItemDelegate>
#include <QVector>
#include <QWidget>
#include <vector>

#include "agk/stats.h"

class QLabel;
class QVBoxLayout;

// White rounded panel with an optional title.
class Card : public QFrame
{
    Q_OBJECT
public:
    explicit Card(const QString& title = QString(), QWidget* parent = nullptr);
    QVBoxLayout* body() const { return body_; }
    void setTitle(const QString& t);

private:
    QLabel* title_ = nullptr;
    QVBoxLayout* body_ = nullptr;
};

class MetricTile : public QFrame
{
    Q_OBJECT
public:
    explicit MetricTile(const QString& label, QWidget* parent = nullptr);
    void setValue(const QString& value, const QString& sub = QString());

private:
    QLabel* value_;
    QLabel* sub_;
};

// Packets-over-time area chart with hover read-out.
class TimelineChart : public QWidget
{
    Q_OBJECT
public:
    explicit TimelineChart(QWidget* parent = nullptr);
    void setBuckets(std::vector<agk::TimeBucket> b, int64_t originUs);
    // Live mode: values appended one by one (e.g. capture progress).
    void setSeries(const QVector<double>& values, const QString& unit, double stepSec = 1.0);
    void clear();
    QSize sizeHint() const override { return {600, 180}; }

protected:
    void paintEvent(QPaintEvent*) override;
    void mouseMoveEvent(QMouseEvent* e) override;
    void leaveEvent(QEvent*) override;

private:
    QRectF plotRect() const;
    QVector<double> values_;
    QVector<int64_t> starts_;
    int64_t originUs_ = 0;
    int64_t stepUs_ = 0;
    QString unit_ = "paket";
    double stepSec_ = 1.0; // seconds between points in live (series) mode
    int hover_ = -1;
};

// Horizontal labelled bars (protocol distribution etc.)
class BarList : public QWidget
{
    Q_OBJECT
public:
    struct Item
    {
        QString label;
        double value = 0;
        QString valueText;
    };
    explicit BarList(QWidget* parent = nullptr);
    void setItems(const std::vector<Item>& items);
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override { return {200, 60}; }

protected:
    void paintEvent(QPaintEvent*) override;

private:
    std::vector<Item> items_;
};

// Paints severity as a small tinted pill.
class SeverityDelegate : public QStyledItemDelegate
{
    Q_OBJECT
public:
    using QStyledItemDelegate::QStyledItemDelegate;
    void paint(QPainter* p, const QStyleOptionViewItem& opt, const QModelIndex& idx) const override;
    QSize sizeHint(const QStyleOptionViewItem& opt, const QModelIndex& idx) const override;
};

// Hex + ASCII dump with byte-range highlighting.
class HexView : public QPlainTextEdit
{
    Q_OBJECT
public:
    explicit HexView(QWidget* parent = nullptr);
    void setBytes(const std::vector<uint8_t>& bytes);
    void highlight(uint32_t offset, uint32_t length);
    void clearBytes();

private:
    std::vector<uint8_t> bytes_;
};

// Small label used as a centered placeholder.
class EmptyState : public QWidget
{
    Q_OBJECT
public:
    EmptyState(const QString& title, const QString& text, QWidget* parent = nullptr);
    QVBoxLayout* actions() const { return actions_; }

private:
    QVBoxLayout* actions_;
};

QFont monoFont();

#include "widgets.h"

#include <QApplication>
#include <QFontDatabase>
#include <QLabel>
#include <QLocale>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QTextBlock>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>

#include "models.h"
#include "theme.h"

QFont monoFont()
{
    QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
#ifdef Q_OS_WIN
    f.setFamilies({"Cascadia Mono", "Consolas", "Courier New"});
#endif
    f.setPointSizeF(std::max(9.0, QFont().pointSizeF() - 0.5));
    return f;
}

// ------------------------------------------------------------------- Card

Card::Card(const QString& title, QWidget* parent) : QFrame(parent)
{
    setObjectName("Card");
    body_ = new QVBoxLayout(this);
    body_->setContentsMargins(16, 14, 16, 16);
    body_->setSpacing(10);
    if (!title.isEmpty())
    {
        title_ = new QLabel(title, this);
        title_->setObjectName("CardTitle");
        body_->addWidget(title_);
    }
}

void Card::setTitle(const QString& t)
{
    if (!title_)
    {
        title_ = new QLabel(this);
        title_->setObjectName("CardTitle");
        body_->insertWidget(0, title_);
    }
    title_->setText(t);
}

// ------------------------------------------------------------- MetricTile

MetricTile::MetricTile(const QString& label, QWidget* parent) : QFrame(parent)
{
    setObjectName("Card");
    auto* l = new QVBoxLayout(this);
    l->setContentsMargins(16, 12, 16, 14);
    l->setSpacing(2);
    auto* k = new QLabel(QLocale(QLocale::Turkish).toUpper(label), this);
    k->setObjectName("MetricLabel");
    value_ = new QLabel("-", this);
    value_->setObjectName("MetricValue");
    sub_ = new QLabel(this);
    sub_->setObjectName("Muted");
    l->addWidget(k);
    l->addWidget(value_);
    l->addWidget(sub_);
    setMinimumWidth(150);
}

void MetricTile::setValue(const QString& value, const QString& sub)
{
    value_->setText(value);
    sub_->setText(sub);
    sub_->setVisible(!sub.isEmpty());
}

// ---------------------------------------------------------- TimelineChart

TimelineChart::TimelineChart(QWidget* parent) : QWidget(parent)
{
    setMouseTracking(true);
    setMinimumHeight(150);
}

void TimelineChart::setBuckets(std::vector<agk::TimeBucket> b, int64_t originUs)
{
    values_.clear();
    starts_.clear();
    for (const auto& x : b)
    {
        values_.push_back(static_cast<double>(x.packets));
        starts_.push_back(x.startUs);
    }
    originUs_ = originUs;
    stepUs_ = b.size() > 1 ? b[1].startUs - b[0].startUs : 1000000;
    unit_ = "paket";
    hover_ = -1;
    update();
}

void TimelineChart::setSeries(const QVector<double>& values, const QString& unit, double stepSec)
{
    values_ = values;
    starts_.clear();
    unit_ = unit;
    stepSec_ = stepSec > 0 ? stepSec : 1.0;
    stepUs_ = 1000000;
    hover_ = -1;
    update();
}

void TimelineChart::clear()
{
    values_.clear();
    starts_.clear();
    update();
}

QRectF TimelineChart::plotRect() const { return QRectF(48, 10, width() - 60, height() - 34); }

static QString compactNumber(double v)
{
    if (v > 0 && v < 10 && std::fabs(v - std::round(v)) > 1e-9) return QString::number(v, 'f', 1);
    if (v >= 1e6) return QString::number(v / 1e6, 'f', 1) + "M";
    if (v >= 1e4) return QString::number(v / 1e3, 'f', 0) + "K";
    if (v >= 1e3) return QString::number(v / 1e3, 'f', 1) + "K";
    return QString::number(v, 'f', 0);
}

void TimelineChart::paintEvent(QPaintEvent*)
{
    const Theme& t = Theme::current();
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    QRectF r = plotRect();
    QFont small = font();
    small.setPointSizeF(small.pointSizeF() - 1);
    p.setFont(small);

    if (values_.size() < 2)
    {
        p.setPen(t.muted);
        p.drawText(rect(), Qt::AlignCenter, "Gösterilecek zaman verisi yok");
        return;
    }

    double maxV = *std::max_element(values_.begin(), values_.end());
    if (maxV <= 0) maxV = 1;
    // nice axis: 3 steps of 1/2/2.5/5 x 10^k
    double raw = maxV / 3.0;
    double mag = std::pow(10.0, std::floor(std::log10(raw)));
    double step = mag;
    for (double m : {1.0, 2.0, 2.5, 5.0, 10.0})
        if (m * mag >= raw)
        {
            step = m * mag;
            break;
        }
    double nice = step * 3.0;

    // grid
    p.setPen(QPen(t.border, 1));
    for (int i = 0; i <= 3; ++i)
    {
        double y = r.top() + r.height() * i / 3.0;
        p.drawLine(QPointF(r.left(), y), QPointF(r.right(), y));
        p.setPen(t.muted);
        p.drawText(QRectF(0, y - 8, r.left() - 8, 16), Qt::AlignRight | Qt::AlignVCenter,
                   compactNumber(nice * (3 - i) / 3.0));
        p.setPen(QPen(t.border, 1));
    }

    const int n = values_.size();
    auto pt = [&](int i) {
        double x = r.left() + r.width() * i / (n - 1);
        double y = r.bottom() - r.height() * (values_[i] / nice);
        return QPointF(x, y);
    };
    QPainterPath line;
    line.moveTo(pt(0));
    for (int i = 1; i < n; ++i) line.lineTo(pt(i));
    QPainterPath area = line;
    area.lineTo(QPointF(r.right(), r.bottom()));
    area.lineTo(QPointF(r.left(), r.bottom()));
    area.closeSubpath();
    QColor fill = t.accent;
    fill.setAlpha(t.dark ? 50 : 28);
    p.fillPath(area, fill);
    p.setPen(QPen(t.accent, 1.6));
    p.drawPath(line);

    // x labels
    p.setPen(t.muted);
    auto label = [&](int i) -> QString {
        if (!starts_.isEmpty())
        {
            double sec = static_cast<double>(starts_[i] - originUs_) / 1e6;
            if (sec <= 0) return QString("0 sn");
            if (sec < 1) return QString::number(sec * 1000, 'f', 0) + " ms";
            return QString::number(sec, 'f', sec < 10 ? 1 : 0) + " sn";
        }
        double sec = i * stepSec_;
        return QString::number(sec, 'f', std::fmod(sec, 1.0) == 0.0 ? 0 : 1) + " sn";
    };
    p.drawText(QRectF(r.left(), r.bottom() + 4, 100, 18), Qt::AlignLeft | Qt::AlignTop, label(0));
    p.drawText(QRectF(r.right() - 100, r.bottom() + 4, 100, 18), Qt::AlignRight | Qt::AlignTop, label(n - 1));

    if (hover_ >= 0 && hover_ < n)
    {
        QPointF h = pt(hover_);
        p.setPen(QPen(t.muted, 1, Qt::DashLine));
        p.drawLine(QPointF(h.x(), r.top()), QPointF(h.x(), r.bottom()));
        p.setPen(Qt::NoPen);
        p.setBrush(t.accent);
        p.drawEllipse(h, 3.5, 3.5);
        QString txt = QString("%1  ·  %2 %3").arg(label(hover_)).arg(compactNumber(values_[hover_])).arg(unit_);
        QFontMetrics fm(small);
        QRectF box(0, 0, fm.horizontalAdvance(txt) + 16, fm.height() + 8);
        double bx = std::min(h.x() + 8, r.right() - box.width());
        box.moveTo(bx, r.top());
        p.setBrush(t.surface);
        p.setPen(t.border);
        p.drawRoundedRect(box, 4, 4);
        p.setPen(t.text);
        p.drawText(box, Qt::AlignCenter, txt);
    }
}

void TimelineChart::mouseMoveEvent(QMouseEvent* e)
{
    QRectF r = plotRect();
    if (values_.size() < 2 || !r.contains(e->position()))
    {
        if (hover_ != -1)
        {
            hover_ = -1;
            update();
        }
        return;
    }
    int n = values_.size();
    int idx = static_cast<int>(std::lround((e->position().x() - r.left()) / r.width() * (n - 1)));
    idx = std::clamp(idx, 0, n - 1);
    if (idx != hover_)
    {
        hover_ = idx;
        update();
    }
}

void TimelineChart::leaveEvent(QEvent*)
{
    hover_ = -1;
    update();
}

// ---------------------------------------------------------------- BarList

BarList::BarList(QWidget* parent) : QWidget(parent) {}

void BarList::setItems(const std::vector<Item>& items)
{
    items_ = items;
    updateGeometry();
    update();
}

QSize BarList::sizeHint() const
{
    int rowH = fontMetrics().height() + 12;
    return {320, std::max<int>(60, static_cast<int>(items_.size()) * rowH)};
}

void BarList::paintEvent(QPaintEvent*)
{
    const Theme& t = Theme::current();
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    if (items_.empty())
    {
        p.setPen(t.muted);
        p.drawText(rect(), Qt::AlignCenter, "Veri yok");
        return;
    }
    QFontMetrics fm(font());
    int rowH = fm.height() + 12;
    double maxV = 0;
    int labelW = 0, valueW = 0;
    for (const auto& it : items_)
    {
        maxV = std::max(maxV, it.value);
        labelW = std::max(labelW, fm.horizontalAdvance(it.label));
        valueW = std::max(valueW, fm.horizontalAdvance(it.valueText));
    }
    labelW = std::min(labelW + 12, width() / 3);
    valueW += 12;
    double barW = std::max(20, width() - labelW - valueW);
    QColor track = t.border;
    track.setAlpha(t.dark ? 120 : 160);
    for (size_t i = 0; i < items_.size(); ++i)
    {
        const auto& it = items_[i];
        int y = static_cast<int>(i) * rowH;
        p.setPen(t.text);
        p.drawText(QRect(0, y, labelW - 8, rowH), Qt::AlignLeft | Qt::AlignVCenter,
                   fm.elidedText(it.label, Qt::ElideRight, labelW - 8));
        QRectF tr(labelW, y + rowH / 2.0 - 3, barW, 6);
        p.setPen(Qt::NoPen);
        p.setBrush(track);
        p.drawRoundedRect(tr, 3, 3);
        QRectF fr = tr;
        fr.setWidth(maxV > 0 ? std::max(3.0, barW * it.value / maxV) : 0);
        p.setBrush(t.accent);
        p.drawRoundedRect(fr, 3, 3);
        p.setPen(t.muted);
        p.drawText(QRect(static_cast<int>(labelW + barW), y, valueW, rowH), Qt::AlignRight | Qt::AlignVCenter, it.valueText);
    }
}

// ------------------------------------------------------- SeverityDelegate

void SeverityDelegate::paint(QPainter* p, const QStyleOptionViewItem& opt, const QModelIndex& idx) const
{
    QStyleOptionViewItem o(opt);
    initStyleOption(&o, idx);
    QString text = o.text;
    o.text.clear();
    QStyle* style = o.widget ? o.widget->style() : QApplication::style();
    style->drawControl(QStyle::CE_ItemViewItem, &o, p, o.widget);

    QVariant sv = idx.data(SeverityRole);
    if (!sv.isValid()) return;
    auto sev = static_cast<agk::Severity>(sv.toInt());
    const Theme& t = Theme::current();
    p->save();
    p->setRenderHint(QPainter::Antialiasing);
    QFont f = o.font;
    f.setPointSizeF(f.pointSizeF() - 0.5);
    f.setWeight(QFont::DemiBold);
    QFontMetrics fm(f);
    int w = fm.horizontalAdvance(text) + 26;
    int h = fm.height() + 4;
    QRect pill(o.rect.left() + 6, o.rect.center().y() - h / 2, w, h);
    p->setPen(Qt::NoPen);
    p->setBrush(t.severityBg(sev));
    p->drawRoundedRect(pill, h / 2.0, h / 2.0);
    p->setBrush(t.severity(sev));
    p->drawEllipse(QPointF(pill.left() + 10, pill.center().y() + 0.5), 2.5, 2.5);
    p->setPen(t.severity(sev));
    p->setFont(f);
    p->drawText(pill.adjusted(17, 0, -4, 0), Qt::AlignVCenter | Qt::AlignLeft, text);
    p->restore();
}

QSize SeverityDelegate::sizeHint(const QStyleOptionViewItem& opt, const QModelIndex& idx) const
{
    QSize s = QStyledItemDelegate::sizeHint(opt, idx);
    s.setWidth(s.width() + 30);
    return s;
}

// ---------------------------------------------------------------- HexView

namespace {
constexpr int kLineChars = 72; // without newline
int hexCol(int i) { return 6 + i * 3 + (i >= 8 ? 1 : 0); }
int asciiCol(int i) { return 56 + i; }
} // namespace

HexView::HexView(QWidget* parent) : QPlainTextEdit(parent)
{
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setFont(monoFont());
    setPlaceholderText("Bir paket seçin");
    setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
}

void HexView::clearBytes()
{
    bytes_.clear();
    setPlainText(QString());
    setExtraSelections({});
}

void HexView::setBytes(const std::vector<uint8_t>& bytes)
{
    bytes_ = bytes;
    QString out;
    const size_t lines = (bytes.size() + 15) / 16;
    out.reserve(static_cast<int>(lines * (kLineChars + 1)));
    static const char* hex = "0123456789abcdef";
    for (size_t l = 0; l < lines; ++l)
    {
        QString line(kLineChars, ' ');
        QString off = QString("%1").arg(l * 16, 4, 16, QChar('0'));
        for (int k = 0; k < 4 && k < off.size(); ++k) line[k] = off[k];
        for (int i = 0; i < 16; ++i)
        {
            size_t idx = l * 16 + static_cast<size_t>(i);
            if (idx >= bytes.size()) break;
            uint8_t b = bytes[idx];
            line[hexCol(i)] = QChar(hex[b >> 4]);
            line[hexCol(i) + 1] = QChar(hex[b & 15]);
            line[asciiCol(i)] = (b >= 32 && b <= 126) ? QChar(b) : QChar('.');
        }
        out += line;
        if (l + 1 < lines) out += '\n';
    }
    setPlainText(out);
    setExtraSelections({});
}

void HexView::highlight(uint32_t offset, uint32_t length)
{
    QList<QTextEdit::ExtraSelection> sels;
    if (length == 0 || offset >= bytes_.size())
    {
        setExtraSelections(sels);
        return;
    }
    uint32_t end = std::min<uint32_t>(offset + length, static_cast<uint32_t>(bytes_.size()));
    QColor bg = Theme::current().accent;
    bg.setAlpha(Theme::current().dark ? 90 : 55);
    QTextCharFormat fmt;
    fmt.setBackground(bg);

    QTextCursor first;
    for (uint32_t lineStart = offset - offset % 16; lineStart < end; lineStart += 16)
    {
        int line = static_cast<int>(lineStart / 16);
        int a = static_cast<int>(std::max(offset, lineStart) - lineStart);
        int b = static_cast<int>(std::min(end, lineStart + 16) - lineStart) - 1;
        QTextBlock block = document()->findBlockByNumber(line);
        if (!block.isValid()) break;
        int base = block.position();
        auto add = [&](int from, int to) {
            QTextEdit::ExtraSelection s;
            s.cursor = QTextCursor(document());
            s.cursor.setPosition(base + from);
            s.cursor.setPosition(base + to, QTextCursor::KeepAnchor);
            s.format = fmt;
            sels.push_back(s);
        };
        add(hexCol(a), hexCol(b) + 2);
        add(asciiCol(a), asciiCol(b) + 1);
        if (first.isNull()) first = sels.front().cursor;
    }
    setExtraSelections(sels);
    if (!first.isNull())
    {
        QTextCursor c(document());
        c.setPosition(first.selectionStart());
        setTextCursor(c);
        ensureCursorVisible();
    }
}

// ------------------------------------------------------------- EmptyState

EmptyState::EmptyState(const QString& title, const QString& text, QWidget* parent) : QWidget(parent)
{
    auto* outer = new QVBoxLayout(this);
    outer->addStretch(1);
    auto* t = new QLabel(title, this);
    QFont f = t->font();
    f.setPointSizeF(f.pointSizeF() + 4);
    f.setWeight(QFont::DemiBold);
    t->setFont(f);
    t->setAlignment(Qt::AlignCenter);
    auto* d = new QLabel(text, this);
    d->setObjectName("Muted");
    d->setAlignment(Qt::AlignCenter);
    d->setWordWrap(true);
    d->setFixedWidth(460);
    d->setMinimumHeight(d->heightForWidth(460));
    outer->addWidget(t, 0, Qt::AlignHCenter);
    outer->addSpacing(4);
    outer->addWidget(d, 0, Qt::AlignHCenter);
    outer->addSpacing(16);
    actions_ = new QVBoxLayout();
    actions_->setSpacing(8);
    outer->addLayout(actions_);
    outer->addStretch(2);
}

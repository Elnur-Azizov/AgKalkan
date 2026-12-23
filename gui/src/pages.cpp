#include "pages.h"

#include <QComboBox>
#include <QDesktopServices>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QScrollBar>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTextBrowser>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>

#include "agk/capture.h"
#include "agk/decoder.h"
#include "agk/pcap_reader.h"
#include "agk/report.h"
#include "theme.h"
#include "uihelpers.h"
#include "widgets.h"

using namespace agk;

using namespace ui;

namespace {
QString s(const std::string& v) { return QString::fromStdString(v); }
} // namespace

QTableView* makeTable(QWidget* parent)
{
    auto* v = new QTableView(parent);
    v->verticalHeader()->hide();
    v->verticalHeader()->setDefaultSectionSize(28);
    v->verticalHeader()->setMinimumSectionSize(24);
    v->setShowGrid(false);
    v->setSelectionBehavior(QAbstractItemView::SelectRows);
    v->setSelectionMode(QAbstractItemView::SingleSelection);
    v->setEditTriggers(QAbstractItemView::NoEditTriggers);
    v->setWordWrap(false);
    v->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    v->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    v->horizontalHeader()->setHighlightSections(false);
    v->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    v->horizontalHeader()->setStretchLastSection(true);
    v->setTextElideMode(Qt::ElideRight);
    return v;
}

// =================================================================== Overview

OverviewPage::OverviewPage(QWidget* parent) : QWidget(parent)
{
    setObjectName("Page");
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    stack_ = new QStackedWidget(this);
    outer->addWidget(stack_);

    // ---- empty state
    auto* empty = new EmptyState("Ağınızda ne oluyor?",
                                 "Canlı yakalamayı başlatın: hangi uygulamanın nereye bağlandığını ve şüpheli "
                                 "davranışları anında görün. Elinizde bir pcap veya pcapng dosyası varsa onu da "
                                 "açabilir ya da bu pencereye sürükleyebilirsiniz.",
                                 this);
    empty->setObjectName("Page");
    auto* row = new QHBoxLayout();
    row->addStretch();
    auto* open = new QPushButton("Dosya aç…", empty);
    auto* live = new QPushButton("Canlı yakalama başlat", empty);
    live->setObjectName("Primary");
    row->addWidget(live);
    row->addWidget(open);
    row->addStretch();
    empty->actions()->addLayout(row);
    recentBox_ = new QWidget(empty);
    recentLayout_ = new QVBoxLayout(recentBox_);
    recentLayout_->setContentsMargins(0, 18, 0, 0);
    recentLayout_->setSpacing(2);
    empty->actions()->addWidget(recentBox_, 0, Qt::AlignHCenter);
    connect(open, &QPushButton::clicked, this, &OverviewPage::openFileRequested);
    connect(live, &QPushButton::clicked, this, &OverviewPage::captureRequested);
    stack_->addWidget(empty);

    // ---- content
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    auto* content = new QWidget(scroll);
    auto* l = pageLayout(content);

    auto* tiles = new QHBoxLayout();
    tiles->setSpacing(12);
    tPackets_ = new MetricTile("Paket", content);
    tBytes_ = new MetricTile("Veri", content);
    tDuration_ = new MetricTile("Süre", content);
    tAlerts_ = new MetricTile("Uyarı", content);
    for (auto* t : {tPackets_, tBytes_, tDuration_, tAlerts_}) tiles->addWidget(t, 1);
    l->addLayout(tiles);

    auto* tlCard = new Card("Zamana göre trafik", content);
    timeline_ = new TimelineChart(tlCard);
    timeline_->setMinimumHeight(170);
    tlCard->body()->addWidget(timeline_);
    l->addWidget(tlCard);

    auto* two = new QHBoxLayout();
    two->setSpacing(12);
    auto* protoCard = new Card("Protokol dağılımı", content);
    protocols_ = new BarList(protoCard);
    protoCard->body()->addWidget(protocols_);
    protoCard->body()->addStretch();
    auto* alertCard = new Card("Öne çıkan uyarılar", content);
    severityRow_ = new QWidget(alertCard);
    auto* sevLayout = new QHBoxLayout(severityRow_);
    sevLayout->setContentsMargins(0, 0, 0, 0);
    sevLayout->setSpacing(14);
    alertCard->body()->addWidget(severityRow_);
    topAlerts_ = new QVBoxLayout();
    topAlerts_->setSpacing(0);
    alertCard->body()->addLayout(topAlerts_);
    alertCard->body()->addStretch();
    auto* all = new QPushButton("Tüm uyarıları göster", alertCard);
    all->setObjectName("Link");
    connect(all, &QPushButton::clicked, this, &OverviewPage::showAllAlerts);
    alertCard->body()->addWidget(all, 0, Qt::AlignLeft);
    two->addWidget(protoCard, 1);
    two->addWidget(alertCard, 1);
    l->addLayout(two);

    notesCard_ = new Card("Notlar", content);
    notes_ = new QLabel(notesCard_);
    notes_->setWordWrap(true);
    notes_->setObjectName("Muted");
    notesCard_->body()->addWidget(notes_);
    l->addWidget(notesCard_);
    l->addStretch();

    scroll->setWidget(content);
    stack_->addWidget(scroll);
}

void OverviewPage::setRecentFiles(const QStringList& files)
{
    while (QLayoutItem* it = recentLayout_->takeAt(0))
    {
        delete it->widget();
        delete it;
    }
    if (files.isEmpty())
    {
        recentBox_->hide();
        return;
    }
    recentBox_->show();
    recentLayout_->addWidget(mutedLabel("Son açılan dosyalar", recentBox_), 0, Qt::AlignHCenter);
    for (const QString& f : files.mid(0, 5))
    {
        auto* b = new QPushButton(QFileInfo(f).fileName(), recentBox_);
        b->setObjectName("Link");
        b->setToolTip(f);
        connect(b, &QPushButton::clicked, this, [this, f] { emit openRecentRequested(f); });
        recentLayout_->addWidget(b, 0, Qt::AlignHCenter);
    }
}

void OverviewPage::setResult(ResultPtr r)
{
    result_ = std::move(r);
    if (!result_)
    {
        stack_->setCurrentIndex(0);
        return;
    }
    stack_->setCurrentIndex(1);
    const AnalysisResult& a = *result_;
    const Stats& st = a.stats;
    QLocale loc(QLocale::Turkish);

    tPackets_->setValue(loc.toString(static_cast<qulonglong>(a.totalPackets)),
                        st.malformed ? QString("%1 bozuk").arg(st.malformed) : QString(s(a.format)));
    tBytes_->setValue(s(formatBytes(st.bytes)),
                      st.durationUs() > 0
                          ? s(formatBytes(static_cast<uint64_t>(st.bytes * 1e6 / static_cast<double>(st.durationUs())))) + "/sn"
                          : QString());
    tDuration_->setValue(s(formatDuration(st.durationUs())),
                         st.packets ? s(formatTimestamp(st.firstTsUs, true)).left(16) : QString());
    size_t serious = a.alertCount(Severity::Critical) + a.alertCount(Severity::High);
    tAlerts_->setValue(QString::number(a.alerts.size()), serious ? QString("%1 kritik/yüksek").arg(serious)
                                                                 : QString("ciddi uyarı yok"));

    timeline_->setBuckets(st.timeline(160), st.firstTsUs);

    std::vector<BarList::Item> items;
    std::vector<std::pair<size_t, Counter>> v;
    for (size_t i = 0; i < st.byProto.size(); ++i)
        if (st.byProto[i].packets) v.emplace_back(i, st.byProto[i]);
    std::sort(v.begin(), v.end(), [](const auto& x, const auto& y) { return x.second.packets > y.second.packets; });
    for (size_t i = 0; i < v.size() && i < 8; ++i)
    {
        double pct = st.packets ? 100.0 * static_cast<double>(v[i].second.packets) / static_cast<double>(st.packets) : 0;
        items.push_back({QString::fromUtf8(protoName(static_cast<Proto>(v[i].first))), static_cast<double>(v[i].second.packets),
                         QString("%1  ·  %%2").arg(loc.toString(static_cast<qulonglong>(v[i].second.packets))).arg(pct, 0, 'f', 1)});
    }
    protocols_->setItems(items);

    // severity counters
    auto* sl = static_cast<QHBoxLayout*>(severityRow_->layout());
    while (QLayoutItem* it = sl->takeAt(0))
    {
        delete it->widget();
        delete it;
    }
    const Theme& t = Theme::current();
    for (int i = 4; i >= 0; --i)
    {
        auto sev = static_cast<Severity>(i);
        auto* lab = new QLabel(severityRow_);
        lab->setTextFormat(Qt::RichText);
        lab->setText(QString("<span style='color:%1'>●</span> %2 <b>%3</b>")
                         .arg(t.severity(sev).name(), QString::fromUtf8(severityName(sev)))
                         .arg(a.alertCount(sev)));
        sl->addWidget(lab);
    }
    sl->addStretch();

    while (QLayoutItem* it = topAlerts_->takeAt(0))
    {
        delete it->widget();
        delete it;
    }
    if (a.alerts.empty())
    {
        topAlerts_->addWidget(mutedLabel("Kurallarla eşleşen şüpheli davranış bulunmadı.", this));
    }
    for (size_t i = 0; i < a.alerts.size() && i < 6; ++i)
    {
        const Alert& al = a.alerts[i];
        auto* b = new QPushButton(this);
        b->setObjectName("NavButton");
        b->setCursor(Qt::PointingHandCursor);
        QString txt = QString("%1   %2  ·  %3 → %4")
                          .arg(QString::fromUtf8(severityName(al.severity)), s(al.title), s(al.srcText()), s(al.dstText()));
        b->setText(b->fontMetrics().elidedText(txt, Qt::ElideRight, 520));
        b->setToolTip(s(al.evidence));
        int idx = static_cast<int>(i);
        connect(b, &QPushButton::clicked, this, [this, idx] { emit alertActivated(idx); });
        topAlerts_->addWidget(b);
    }

    QStringList notes;
    for (const auto& w : a.warnings) notes << s(w);
    if (st.fragments) notes << QString("%1 IP parçası bulundu.").arg(st.fragments);
    if (!a.credentials.empty())
        notes << QString("%1 açık metin kimlik bilgisi bulundu; değerler varsayılan olarak maskelenir.").arg(a.credentials.size());
    if (a.elapsedSec > 0)
        notes << QString("Analiz %1 sn sürdü. Dosya: %2 (%3)")
                     .arg(a.elapsedSec, 0, 'f', 2)
                     .arg(s(pathToUtf8(a.file.filename())), s(formatBytes(a.fileSize)));
    else
        notes << QString("Canlı yakalama. Dosya: %1 (%2)").arg(s(pathToUtf8(a.file.filename())), s(formatBytes(a.fileSize)));
    notes_->setText(notes.join("\n"));
}

// =================================================================== Alerts

AlertsPage::AlertsPage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    stack_ = new QStackedWidget(this);
    auto* empty = new EmptyState("Uyarı yok", "Yakalama sırasında veya bir dosya açıldığında tespit edilen şüpheli davranışlar burada listelenir.", this);
    stack_->addWidget(empty);

    auto* content = new QWidget(this);
    auto* cl = new QVBoxLayout(content);
    cl->setContentsMargins(0, 0, 0, 0);
    cl->setSpacing(10);
    auto* bar = new QHBoxLayout();
    severity_ = new QComboBox(content);
    severity_->addItem("Tüm önem seviyeleri", 0);
    severity_->addItem("Düşük ve üzeri", 1);
    severity_->addItem("Orta ve üzeri", 2);
    severity_->addItem("Yüksek ve üzeri", 3);
    severity_->addItem("Yalnızca kritik", 4);
    search_ = new QLineEdit(content);
    search_->setPlaceholderText("Uyarılarda ara (başlık, adres, kanıt)");
    search_->setClearButtonEnabled(true);
    bar->addWidget(severity_);
    bar->addWidget(search_, 1);
    cl->addLayout(bar);

    auto* split = new QSplitter(Qt::Horizontal, content);
    model_ = new AlertModel(this);
    view_ = makeTable(split);
    view_->setModel(model_);
    view_->setItemDelegateForColumn(AlertModel::ColSeverity, new SeverityDelegate(view_));
    view_->horizontalHeader()->setSectionResizeMode(AlertModel::ColTitle, QHeaderView::Stretch);
    view_->horizontalHeader()->setStretchLastSection(false);
    view_->setColumnWidth(AlertModel::ColSeverity, 100);
    view_->setColumnWidth(AlertModel::ColSource, 128);
    view_->setColumnWidth(AlertModel::ColDest, 128);
    view_->setColumnWidth(AlertModel::ColConfidence, 60);
    view_->setColumnWidth(AlertModel::ColCount_, 56);
    view_->setColumnHidden(AlertModel::ColTime, true);
    view_->horizontalHeader()->setMinimumSectionSize(48);

    auto* right = new QWidget(split);
    auto* rl = new QVBoxLayout(right);
    rl->setContentsMargins(0, 0, 0, 0);
    rl->setSpacing(8);
    detail_ = new QTextBrowser(right);
    detail_->setOpenExternalLinks(true);
    gotoPacket_ = new QPushButton("İlgili pakete git", right);
    gotoPacket_->setEnabled(false);
    rl->addWidget(detail_, 1);
    rl->addWidget(gotoPacket_, 0, Qt::AlignLeft);
    split->addWidget(view_);
    split->addWidget(right);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    cl->addWidget(split, 1);
    stack_->addWidget(content);
    l->addWidget(stack_);

    connect(severity_, &QComboBox::currentIndexChanged, this, &AlertsPage::applyFilter);
    connect(search_, &QLineEdit::textChanged, this, &AlertsPage::applyFilter);
    connect(view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, &AlertsPage::showCurrent);
    connect(gotoPacket_, &QPushButton::clicked, this, [this] {
        const Alert* a = model_->alertAt(view_->currentIndex().row());
        if (a && !a->samplePackets.empty() && a->samplePackets.front()) emit showPacket(a->samplePackets.front());
    });
}

void AlertsPage::setResult(ResultPtr r)
{
    result_ = std::move(r);
    model_->setResult(result_);
    stack_->setCurrentIndex(result_ && !result_->alerts.empty() ? 1 : 0);
    applyFilter();
}

void AlertsPage::refreshLive()
{
    if (!result_) return;
    const std::string key = currentKey_;
    refreshing_ = true;
    model_->setFilter(severity_->currentData().toInt(), search_->text());
    stack_->setCurrentIndex(result_->alerts.empty() ? 0 : 1);
    int row = model_->rowCount() > 0 ? 0 : -1;
    for (int i = 0; i < model_->rowCount(); ++i)
    {
        const Alert* a = model_->alertAt(i);
        if (a->ruleId + a->srcText() + a->dstText() == key) row = i;
    }
    if (row >= 0) view_->selectRow(row);
    refreshing_ = false;
    showCurrent();
}

void AlertsPage::applyFilter()
{
    model_->setFilter(severity_->currentData().toInt(), search_->text());
    if (model_->rowCount() > 0) view_->selectRow(0);
    else showCurrent();
}

void AlertsPage::selectAlert(int alertIndex)
{
    severity_->setCurrentIndex(0);
    search_->clear();
    if (!result_ || alertIndex < 0) return;
    for (int row = 0; row < model_->rowCount(); ++row)
        if (model_->alertAt(row) == &result_->alerts[static_cast<size_t>(alertIndex)])
        {
            view_->selectRow(row);
            view_->scrollTo(model_->index(row, 0));
            return;
        }
}

void AlertsPage::showCurrent()
{
    if (refreshing_) return;
    const Alert* a = model_->alertAt(view_->currentIndex().row());
    currentKey_ = a ? a->ruleId + a->srcText() + a->dstText() : std::string();
    gotoPacket_->setEnabled(a && !a->samplePackets.empty() && a->samplePackets.front());
    if (!a)
    {
        detail_->setHtml(QString("<p style='color:%1'>Ayrıntı için bir uyarı seçin.</p>").arg(Theme::current().muted.name()));
        return;
    }
    const Theme& t = Theme::current();
    auto esc = [](const std::string& v) { return QString::fromStdString(v).toHtmlEscaped(); };
    QString html;
    html += QString("<div style='font-size:15px;font-weight:600;margin-bottom:4px'>%1</div>").arg(esc(a->title));
    html += QString("<div style='margin-bottom:12px'><span style='color:%1;font-weight:600'>● %2</span>"
                    "<span style='color:%3'> &nbsp;·&nbsp; %%4 güven &nbsp;·&nbsp; %5</span></div>")
                .arg(t.severity(a->severity).name(), QString::fromUtf8(severityName(a->severity)), t.muted.name())
                .arg(a->confidence)
                .arg(esc(a->ruleId));
    auto row = [&](const QString& k, const QString& v) {
        return QString("<tr><td style='color:%1;padding:2px 12px 2px 0;white-space:nowrap'>%2</td><td>%3</td></tr>")
            .arg(t.muted.name(), k, v);
    };
    html += "<table cellspacing='0'>";
    html += row("Kaynak", esc(a->srcText()));
    html += row("Hedef", esc(a->dstText()));
    if (a->firstTsUs) html += row("Zaman", esc(formatTimestamp(a->firstTsUs, true)) +
                                               (a->lastTsUs > a->firstTsUs ? " – " + esc(formatTimestamp(a->lastTsUs)) : ""));
    html += row("Adet", QString::number(a->count));
    if (!a->mitre.empty())
    {
        QString id = esc(a->mitre);
        QString url = "https://attack.mitre.org/techniques/" + QString(id).replace('.', '/') + "/";
        html += row("MITRE ATT&amp;CK", QString("<a href='%1' style='color:%2'>%3</a>").arg(url, t.accent.name(), id));
    }
    html += "</table>";
    auto section = [&](const QString& title, const QString& body) {
        return QString("<div style='margin-top:14px;font-weight:600'>%1</div><div style='margin-top:2px'>%2</div>").arg(title, body);
    };
    html += section("Kanıt", esc(a->evidence));
    html += section("Açıklama", esc(a->description));
    html += section("Öneri", esc(a->recommendation));

    if (a->ruleId == "AGK-CRED" && result_)
    {
        QString rows;
        for (const auto& c : result_->credentials)
        {
            if (std::find(a->samplePackets.begin(), a->samplePackets.end(), c.packetNumber) == a->samplePackets.end()) continue;
            rows += QString("<tr><td style='padding-right:10px'>#%1</td><td style='padding-right:10px'>%2</td>"
                            "<td style='padding-right:10px'>%3</td><td><code>%4</code></td></tr>")
                        .arg(c.packetNumber)
                        .arg(esc(c.method), esc(c.user), esc(reveal_ ? c.secret : maskSecret(c.secret)));
        }
        if (!rows.isEmpty())
            html += section(reveal_ ? "Bulunan değerler" : "Bulunan değerler (maskeli)", "<table>" + rows + "</table>");
    }
    detail_->setHtml(html);
}

// =================================================================== Packets

PacketsPage::PacketsPage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    auto* bar = new QHBoxLayout();
    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText("Filtre: tcp · dns · 192.168.1.5 · src 10.0.0.1 · port 443 · cred · serbest metin");
    filter_->setClearButtonEnabled(true);
    count_ = mutedLabel("", this);
    bar->addWidget(filter_, 1);
    bar->addWidget(count_);
    l->addLayout(bar);
    filterError_ = new QLabel(this);
    filterError_->setStyleSheet(QString("color:%1").arg(Theme::current().severity(Severity::Critical).name()));
    filterError_->hide();
    l->addWidget(filterError_);

    auto* split = new QSplitter(Qt::Vertical, this);
    model_ = new PacketModel(this);
    view_ = makeTable(split);
    view_->setModel(model_);
    view_->setSortingEnabled(true);
    view_->sortByColumn(PacketModel::ColNo, Qt::AscendingOrder);
    view_->verticalHeader()->setDefaultSectionSize(26);
    view_->setColumnWidth(PacketModel::ColNo, 70);
    view_->setColumnWidth(PacketModel::ColTime, 100);
    view_->setColumnWidth(PacketModel::ColSource, 160);
    view_->setColumnWidth(PacketModel::ColDest, 160);
    view_->setColumnWidth(PacketModel::ColProto, 80);
    view_->setColumnWidth(PacketModel::ColLength, 72);

    auto* bottom = new QSplitter(Qt::Horizontal, split);
    tree_ = new QTreeWidget(bottom);
    tree_->setHeaderLabels({"Katman / alan", "Değer"});
    tree_->setColumnWidth(0, 200);
    tree_->setUniformRowHeights(true);
    hex_ = new HexView(bottom);
    hex_->setMinimumWidth(hex_->fontMetrics().horizontalAdvance(QString(74, '0')) + 32);
    tree_->setMinimumWidth(280);
    bottom->addWidget(tree_);
    bottom->addWidget(hex_);
    bottom->setStretchFactor(0, 2);
    bottom->setStretchFactor(1, 3);
    split->addWidget(view_);
    split->addWidget(bottom);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    l->addWidget(split, 1);

    connect(filter_, &QLineEdit::returnPressed, this, &PacketsPage::applyFilter);
    connect(filter_, &QLineEdit::textChanged, this, [this](const QString& t) {
        if (t.isEmpty()) applyFilter();
    });
    connect(view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
            [this](const QModelIndex& cur) { showPacket(model_->packetAt(cur.row())); });
    connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* it) {
        if (!it) return;
        QTreeWidgetItem* top = it->parent() ? it->parent() : it;
        hex_->highlight(top->data(0, Qt::UserRole).toUInt(), top->data(0, Qt::UserRole + 1).toUInt());
    });
}

void PacketsPage::setResult(ResultPtr r)
{
    result_ = std::move(r);
    model_->setResult(result_);
    filter_->clear();
    filterError_->hide();
    tree_->clear();
    hex_->clearBytes();
    count_->setText(QString("%1 paket").arg(model_->rowCount()));
}

void PacketsPage::refreshLive()
{
    QScrollBar* sb = view_->verticalScrollBar();
    const bool atEnd = sb->value() >= sb->maximum() - 2 && !view_->currentIndex().isValid();
    model_->appendNew();
    if (atEnd) view_->scrollToBottom();
    count_->setText(model_->rowCount() == static_cast<int>(model_->totalCount())
                        ? QString("%1 paket").arg(model_->rowCount())
                        : QString("%1 / %2 paket").arg(model_->rowCount()).arg(model_->totalCount()));
}

void PacketsPage::setFilterText(const QString& text)
{
    filter_->setText(text);
    applyFilter();
}

void PacketsPage::applyFilter()
{
    QString err;
    if (!model_->setFilter(filter_->text(), &err))
    {
        filter_->setProperty("invalid", true);
        filterError_->setText(err);
        filterError_->show();
    }
    else
    {
        filter_->setProperty("invalid", false);
        filterError_->hide();
        count_->setText(model_->rowCount() == static_cast<int>(model_->totalCount())
                            ? QString("%1 paket").arg(model_->rowCount())
                            : QString("%1 / %2 paket").arg(model_->rowCount()).arg(model_->totalCount()));
    }
    filter_->style()->unpolish(filter_);
    filter_->style()->polish(filter_);
    tree_->clear();
    hex_->clearBytes();
}

void PacketsPage::goToPacket(uint32_t number)
{
    int row = model_->rowForNumber(number);
    if (row < 0)
    {
        filter_->clear();
        applyFilter();
        row = model_->rowForNumber(number);
    }
    if (row < 0) return;
    view_->selectRow(row);
    view_->scrollTo(model_->index(row, 0), QAbstractItemView::PositionAtCenter);
    view_->setFocus();
}

void PacketsPage::showPacket(const Packet* p)
{
    tree_->clear();
    hex_->clearBytes();
    if (!p || !result_) return;
    std::vector<uint8_t> bytes;
    if (!PcapReader::readAt(result_->file, p->fileOffset, p->capLen, bytes))
    {
        auto* it = new QTreeWidgetItem(tree_, {"Ham veri okunamadı", "Dosya taşınmış veya değişmiş olabilir."});
        (void)it;
        return;
    }
    Packet tmp;
    tmp.number = p->number;
    Dissection dis;
    Decoder::decode(bytes.data(), static_cast<uint32_t>(bytes.size()), p->linkType, tmp, nullptr, &dis);
    QTreeWidgetItem* lastTop = nullptr;
    for (const auto& layer : dis.layers)
    {
        auto* top = new QTreeWidgetItem(tree_, {s(layer.title), QString("%1 bayt").arg(layer.length)});
        top->setData(0, Qt::UserRole, layer.offset);
        top->setData(0, Qt::UserRole + 1, layer.length);
        QFont f = top->font(0);
        f.setWeight(QFont::DemiBold);
        top->setFont(0, f);
        for (const auto& fld : layer.fields)
        {
            QString value = s(fld.value);
            if (!fld.name.empty() && fld.name.find("Parola") != std::string::npos) value = s(maskSecret(fld.value));
            new QTreeWidgetItem(top, {s(fld.name), value});
        }
        lastTop = top;
    }
    tree_->expandAll();
    if (dis.layers.size() > 1) tree_->topLevelItem(0)->setExpanded(false);
    hex_->setBytes(bytes);
    if (lastTop) tree_->setCurrentItem(lastTop);
}

// ============================================================ Conversations

ConversationsPage::ConversationsPage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    auto* bar = new QHBoxLayout();
    search_ = new QLineEdit(this);
    search_->setPlaceholderText("Adres, alan adı, uygulama, port veya protokol ara");
    search_->setClearButtonEnabled(true);
    count_ = mutedLabel("", this);
    bar->addWidget(search_, 1);
    bar->addWidget(count_);
    l->addLayout(bar);
    model_ = new ConversationModel(this);
    view_ = makeTable(this);
    view_->setModel(model_);
    view_->setSortingEnabled(true);
    view_->sortByColumn(ConversationModel::ColBytes, Qt::DescendingOrder);
    view_->setColumnWidth(ConversationModel::ColA, 190);
    view_->setColumnWidth(ConversationModel::ColB, 220);
    view_->setColumnWidth(ConversationModel::ColApp, 130);
    view_->setColumnWidth(ConversationModel::ColProto, 110);
    for (int c = ConversationModel::ColPackets; c < ConversationModel::ColCount; ++c) view_->setColumnWidth(c, 92);
    view_->setColumnWidth(ConversationModel::ColStart, 112);
    l->addWidget(view_, 1);
    l->addWidget(mutedLabel("Çift tıklayınca bu konuşmanın paketleri listelenir.", this));

    connect(search_, &QLineEdit::textChanged, this, [this](const QString& t) {
        model_->setFilter(t);
        count_->setText(QString("%1 konuşma").arg(model_->rowCount()));
    });
    connect(view_, &QTableView::doubleClicked, this, [this](const QModelIndex& idx) {
        const Conversation* c = model_->conversationAt(idx.row());
        if (!c) return;
        QString f = QString("ip %1 ip %2").arg(QString::fromStdString(c->a.toString()), QString::fromStdString(c->b.toString()));
        if (c->portA && c->portB) f += QString(" port %1 port %2").arg(c->portA).arg(c->portB);
        emit filterPackets(f);
    });
}

void ConversationsPage::setResult(ResultPtr r)
{
    search_->clear();
    model_->setResult(std::move(r));
    count_->setText(QString("%1 konuşma").arg(model_->rowCount()));
}

void ConversationsPage::refreshLive()
{
    const Conversation* cur = model_->conversationAt(view_->currentIndex().row());
    const int scroll = view_->verticalScrollBar()->value();
    model_->setFilter(search_->text());
    if (cur)
        for (int i = 0; i < model_->rowCount(); ++i)
            if (model_->conversationAt(i) == cur)
            {
                view_->selectRow(i);
                break;
            }
    view_->verticalScrollBar()->setValue(scroll);
    count_->setText(QString("%1 konuşma").arg(model_->rowCount()));
}

// =================================================================== Stats

void StatsPage::refreshLive(ResultPtr r)
{
    struct State
    {
        int column, scroll;
        Qt::SortOrder order;
    };
    std::vector<State> st;
    for (auto* t : {hosts_, ports_, domains_, protocols_})
        st.push_back({t->horizontalHeader()->sortIndicatorSection(), t->verticalScrollBar()->value(), t->horizontalHeader()->sortIndicatorOrder()});
    setResult(std::move(r));
    size_t i = 0;
    for (auto* t : {hosts_, ports_, domains_, protocols_})
    {
        if (t->rowCount()) t->sortByColumn(st[i].column, st[i].order);
        t->verticalScrollBar()->setValue(st[i++].scroll);
    }
}

StatsPage::StatsPage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    auto* grid = new QGridLayout();
    grid->setSpacing(12);
    auto mk = [&](const QString& title, const QStringList& headers, QTableWidget*& out, int r, int c) {
        auto* card = new Card(title, this);
        out = makeSimpleTable(headers, card);
        card->body()->addWidget(out);
        grid->addWidget(card, r, c);
    };
    mk("Adresler", {"Adres", "Gönderilen", "Alınan", "Paket"}, hosts_, 0, 0);
    mk("Servis portları", {"Port", "Servis", "Paket", "Veri"}, ports_, 0, 1);
    mk("Alan adları (DNS · SNI · HTTP)", {"Ad", "Paket"}, domains_, 1, 0);
    mk("Protokoller", {"Protokol", "Paket", "Veri", "Oran"}, protocols_, 1, 1);
    grid->setRowStretch(0, 1);
    grid->setRowStretch(1, 1);
    l->addLayout(grid, 1);
    l->addWidget(mutedLabel("Bir adres, port veya protokole çift tıklayınca ilgili paketler listelenir.", this));

    connect(hosts_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { emit filterPackets("ip " + hosts_->item(r, 0)->text()); });
    connect(ports_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { emit filterPackets("port " + ports_->item(r, 0)->text()); });
    connect(domains_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { emit filterPackets(domains_->item(r, 0)->text()); });
    connect(protocols_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) { emit filterPackets(protocols_->item(r, 0)->text().toLower()); });
}

void StatsPage::setResult(ResultPtr r)
{
    for (auto* t : {hosts_, ports_, domains_, protocols_})
    {
        t->setSortingEnabled(false);
        t->setRowCount(0);
    }
    if (!r) return;
    const Stats& st = r->stats;
    QLocale loc(QLocale::Turkish);
    auto num = [&](uint64_t v) { return new NumItem(loc.toString(static_cast<qulonglong>(v)), static_cast<double>(v)); };
    auto bytes = [&](uint64_t v) { return new NumItem(s(formatBytes(v)), static_cast<double>(v)); };

    auto hosts = st.topHosts(200);
    hosts_->setRowCount(static_cast<int>(hosts.size()));
    for (int i = 0; i < static_cast<int>(hosts.size()); ++i)
    {
        const auto& h = hosts[static_cast<size_t>(i)];
        auto* a = new QTableWidgetItem(s(h.first.toString()));
        a->setToolTip(h.first.isPrivate() ? "Yerel / özel adres" : "Genel (internet) adresi");
        hosts_->setItem(i, 0, a);
        hosts_->setItem(i, 1, bytes(h.second.sent.bytes));
        hosts_->setItem(i, 2, bytes(h.second.received.bytes));
        hosts_->setItem(i, 3, num(h.second.sent.packets + h.second.received.packets));
    }

    auto ports = Stats::top(st.servicePorts, 200);
    ports_->setRowCount(static_cast<int>(ports.size()));
    for (int i = 0; i < static_cast<int>(ports.size()); ++i)
    {
        const auto& p = ports[static_cast<size_t>(i)];
        ports_->setItem(i, 0, new NumItem(QString::number(p.first), p.first));
        ports_->setItem(i, 1, new QTableWidgetItem(serviceName(p.first)));
        ports_->setItem(i, 2, num(p.second.packets));
        ports_->setItem(i, 3, bytes(p.second.bytes));
    }

    std::vector<std::pair<std::string, Counter>> dv(st.domains.begin(), st.domains.end());
    std::sort(dv.begin(), dv.end(), [](const auto& x, const auto& y) { return x.second.packets > y.second.packets; });
    if (dv.size() > 300) dv.resize(300);
    domains_->setRowCount(static_cast<int>(dv.size()));
    for (int i = 0; i < static_cast<int>(dv.size()); ++i)
    {
        domains_->setItem(i, 0, new QTableWidgetItem(s(dv[static_cast<size_t>(i)].first)));
        domains_->setItem(i, 1, num(dv[static_cast<size_t>(i)].second.packets));
    }

    int row = 0;
    for (size_t i = 0; i < st.byProto.size(); ++i)
    {
        if (!st.byProto[i].packets) continue;
        protocols_->insertRow(row);
        double pct = st.packets ? 100.0 * static_cast<double>(st.byProto[i].packets) / static_cast<double>(st.packets) : 0;
        protocols_->setItem(row, 0, new QTableWidgetItem(QString::fromUtf8(protoName(static_cast<Proto>(i)))));
        protocols_->setItem(row, 1, num(st.byProto[i].packets));
        protocols_->setItem(row, 2, bytes(st.byProto[i].bytes));
        protocols_->setItem(row, 3, new NumItem(QString("%%1").arg(pct, 0, 'f', 1), pct));
        ++row;
    }

    for (auto* t : {hosts_, ports_, domains_, protocols_})
    {
        t->setSortingEnabled(true);
        auto* hh = t->horizontalHeader();
        hh->setStretchLastSection(false);
        for (int c = 0; c < t->columnCount(); ++c)
            hh->setSectionResizeMode(c, c == (t == ports_ ? 1 : 0) ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
    }
    hosts_->sortByColumn(1, Qt::DescendingOrder);
    ports_->sortByColumn(2, Qt::DescendingOrder);
    domains_->sortByColumn(1, Qt::DescendingOrder);
    protocols_->sortByColumn(1, Qt::DescendingOrder);
}

// =================================================================== Capture

CapturePage::CapturePage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    cap_ = new LiveCapture(this);

    auto* form = new Card("Yakalama ayarları", this);
    auto* g = new QGridLayout();
    g->setHorizontalSpacing(12);
    g->setVerticalSpacing(10);
    iface_ = new QComboBox(form);
    iface_->setMinimumWidth(320);
    auto* refresh = new QPushButton("Yenile", form);
    duration_ = new QSpinBox(form);
    duration_->setRange(0, 86400);
    duration_->setValue(0);
    duration_->setSuffix(" sn");
    duration_->setSpecialValueText("Durdurulana kadar");
    duration_->setButtonSymbols(QAbstractSpinBox::NoButtons);
    duration_->setMinimumWidth(160);
    duration_->setToolTip("0 yazarsanız siz durdurana kadar yakalar");
    g->addWidget(new QLabel("Ağ arayüzü", form), 0, 0);
    g->addWidget(iface_, 0, 1);
    g->addWidget(refresh, 0, 2);
    g->addWidget(new QLabel("Süre", form), 1, 0);
    g->addWidget(duration_, 1, 1, Qt::AlignLeft);
#ifdef Q_OS_WIN
    if (npcapAvailable())
    {
        method_ = new QComboBox(form);
        method_->addItem("Npcap", "auto");
        method_->addItem("Windows Paket İzleyicisi (yönetici izni ister)", "windows");
        g->addWidget(new QLabel("Yöntem", form), 2, 0);
        g->addWidget(method_, 2, 1);
        connect(method_, &QComboBox::currentIndexChanged, this, &CapturePage::updateEngineNote);
    }
#endif
    g->setColumnStretch(1, 1);
    form->body()->addLayout(g);
    auto* btns = new QHBoxLayout();
    start_ = new QPushButton("Yakalamayı başlat", form);
    start_->setObjectName("Primary");
    stop_ = new QPushButton("Durdur", form);
    stop_->setEnabled(false);
    btns->addWidget(start_);
    btns->addWidget(stop_);
    btns->addStretch();
    form->body()->addLayout(btns);
    engine_ = mutedLabel("", form);
    engine_->setWordWrap(true);
    form->body()->addWidget(engine_);
    l->addWidget(form);

    auto* live = new Card("Durum", this);
    auto* stats = new QHBoxLayout();
    elapsed_ = new QLabel("Süre: -", live);
    packets_ = new QLabel("Paket: -", live);
    size_ = new QLabel("Veri: -", live);
    status_ = mutedLabel("Hazır", live);
    stats->addWidget(elapsed_);
    stats->addSpacing(24);
    stats->addWidget(packets_);
    stats->addSpacing(24);
    stats->addWidget(size_);
    stats->addSpacing(24);
    stats->addWidget(status_, 1, Qt::AlignRight);
    live->body()->addLayout(stats);
    bar_ = new QProgressBar(live);
    bar_->setTextVisible(false);
    bar_->setRange(0, 100);
    bar_->setValue(0);
    live->body()->addWidget(bar_);
    live->body()->addWidget(mutedLabel("Saniye başına veri (KB)", live));
    chart_ = new TimelineChart(live);
    chart_->setMinimumHeight(160);
    live->body()->addWidget(chart_, 1);
    l->addWidget(live, 1);

    connect(refresh, &QPushButton::clicked, this, &CapturePage::refreshInterfaces);
    connect(start_, &QPushButton::clicked, this, &CapturePage::startCapture);
    connect(stop_, &QPushButton::clicked, this, &CapturePage::stopCapture);
    connect(cap_, &LiveCapture::progress, this, [this](const LiveCapture::Status& st) {
        QLocale loc(QLocale::Turkish);
        elapsed_->setText(QString("Süre: %1 sn").arg(st.elapsedMs / 1000));
        packets_->setText("Paket: " + loc.toString(st.packets));
        size_->setText("Veri: " + s(formatBytes(static_cast<uint64_t>(st.bytes))) +
                       (st.dropped > 0 ? QString("  ·  kayıp: %1").arg(st.dropped) : QString()));
        if (st.running) status_->setText(QString("Yakalanıyor  ·  %1").arg(st.engine));
        if (durationSet_ > 0) bar_->setValue(static_cast<int>(std::min<qint64>(100, st.elapsedMs / 10 / durationSet_)));
    });
    connect(cap_, &LiveCapture::finished, this, [this](bool ok, const QString& msg) {
        setRunning(false);
        bar_->setValue(ok ? 100 : 0);
        status_->setText(ok ? "Yakalama tamamlandı" : msg);
        status_->setToolTip(msg);
        emit captureFinished(ok);
        if (!ok) QMessageBox::warning(this, "Yakalama yapılamadı", msg);
    });
}

bool CapturePage::running() const { return cap_->running(); }

NetInterface CapturePage::currentInterface() const
{
    int i = iface_->currentIndex();
    return i >= 0 && i < static_cast<int>(interfaces_.size()) ? interfaces_[static_cast<size_t>(i)] : NetInterface();
}

void CapturePage::updateEngineNote()
{
#ifdef Q_OS_WIN
    engine_->setText(method_ && method_->currentData().toString() == "auto"
                         ? "Bilgisayarınızda Npcap bulundu, yakalama onunla yapılacak."
                         : "Ek program gerekmez: yakalama, Windows'un kendi paket izleme bileşeniyle yapılır. Başlattığınızda "
                           "Windows yönetici izni ister.");
#else
    engine_->setText("Yakalama için yönetici (root) yetkisi gerekir.");
#endif
    engine_->setText(engine_->text() + " Yalnızca izinli olduğunuz ağlarda yakalama yapın.");
}

void CapturePage::setRate(const Stats& stats, bool complete)
{
    if (stats.perSecond.empty()) return;
    const int64_t first = stats.perSecond.begin()->first;
    // Paketler toplu geldiğinden son saniye henüz eksik olabilir; canlıyken çizilmez.
    const int64_t n = stats.perSecond.rbegin()->first - first + (complete ? 1 : 0);
    if (n < 1) return;
    const int64_t step = (n + 599) / 600;
    QVector<double> v(static_cast<int>((n + step - 1) / step), 0.0);
    for (const auto& kv : stats.perSecond)
    {
        const int64_t i = (kv.first - first) / step;
        if (i < v.size()) v[static_cast<int>(i)] += static_cast<double>(kv.second.bytes) / 1024.0 / static_cast<double>(step);
    }
    chart_->setSeries(v, "KB/sn", static_cast<double>(step));
}

void CapturePage::refreshInterfaces()
{
    if (running()) return;
    QString keep = iface_->currentIndex() >= 0 ? iface_->currentData().toString() : QString();
    interfaces_.clear();
    iface_->clear();
    for (auto& n : listInterfaces())
    {
        if (!n.up || n.loopback) continue;
        QString label = s(n.name);
        if (!n.ipv4.empty()) label += "  ·  " + s(n.ipv4.toString());
        if (!n.description.empty() && n.description != n.name) label += "  ·  " + s(n.description);
        iface_->addItem(label, s(n.id));
        interfaces_.push_back(n);
    }
    int idx = iface_->findData(keep);
    if (idx >= 0) iface_->setCurrentIndex(idx);
    start_->setEnabled(!interfaces_.empty());
    status_->setText(interfaces_.empty() ? "Etkin ağ bağlantısı bulunamadı" : "Hazır");
    updateEngineNote();
}

void CapturePage::startCapture()
{
    if (running()) return;
    if (interfaces_.empty()) refreshInterfaces();
    if (iface_->currentIndex() < 0) return;
    durationSet_ = duration_->value();
    chart_->clear();
    status_->setText("Başlatılıyor…");
    bar_->setRange(0, durationSet_ > 0 ? 100 : 0);
    setRunning(true);
    QString err = cap_->start(currentInterface(), durationSet_, method_ ? method_->currentData().toString() : "auto");
    if (!err.isEmpty())
    {
        setRunning(false);
        status_->setText(err);
        return;
    }
    emit captureStarted(cap_->outputFile(), currentInterface());
}

void CapturePage::stopCapture()
{
    if (!running()) return;
    status_->setText("Durduruluyor…");
    stop_->setEnabled(false);
    cap_->stop();
}

void CapturePage::setRunning(bool on)
{
    start_->setEnabled(!on);
    stop_->setEnabled(on);
    iface_->setEnabled(!on);
    duration_->setEnabled(!on);
    if (method_) method_->setEnabled(!on);
    if (!on) bar_->setRange(0, 100);
}

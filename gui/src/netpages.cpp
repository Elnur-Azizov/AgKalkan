#include "netpages.h"

#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollBar>
#include <QSplitter>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>
#include <map>
#include <set>

#include "pages.h"
#include "theme.h"
#include "uihelpers.h"
#include "widgets.h"

using namespace agk;
using namespace ui;

// ================================================================== Devices

namespace {
enum DevCol
{
    DevIp,
    DevName,
    DevVendor,
    DevMac,
    DevKind,
    DevPorts,
    DevCount
};

double ipKey(const IpAddr& ip)
{
    double k = 0;
    for (size_t i = 0; i < 4; ++i) k = k * 256 + ip.bytes[i];
    return k;
}
} // namespace

DevicesPage::DevicesPage(QWidget* parent) : QWidget(parent), settings_("AgKalkan", "AgKalkan")
{
    auto* l = pageLayout(this);
    auto* bar = new QHBoxLayout();
    iface_ = new QComboBox(this);
    iface_->setMinimumWidth(300);
    scan_ = new QPushButton("Ağı tara", this);
    scan_->setObjectName("Primary");
    ports_ = new QPushButton("Açık portlara bak", this);
    ports_->setEnabled(false);
    ports_->setToolTip("Seçili cihazda yaygın servislerin (web, dosya paylaşımı, uzak masaüstü…) açık olup olmadığını dener");
    bar->addWidget(iface_, 1);
    bar->addWidget(scan_);
    bar->addWidget(ports_);
    l->addLayout(bar);
    bar_ = new QProgressBar(this);
    bar_->setTextVisible(false);
    bar_->hide();
    l->addWidget(bar_);
    table_ = makeSimpleTable({"IP adresi", "Ad", "Üretici", "MAC adresi", "Not", "Açık portlar"}, this);
    table_->setFrameShape(QFrame::StyledPanel);
    table_->setColumnWidth(DevIp, 130);
    table_->setColumnWidth(DevName, 190);
    table_->setColumnWidth(DevVendor, 200);
    table_->setColumnWidth(DevMac, 150);
    table_->setColumnWidth(DevKind, 150);
    l->addWidget(table_, 1);
    status_ = mutedLabel("Aynı ağa bağlı telefon, bilgisayar, yazıcı ve diğer cihazları bulur. Yönetici izni gerekmez.", this);
    status_->setWordWrap(true);
    l->addWidget(status_);

    watcher_ = new QFutureWatcher<QString>(this);
    portWatcher_ = new QFutureWatcher<QStringList>(this);
    connect(watcher_, &QFutureWatcher<QString>::finished, this, &DevicesPage::onFinished);
    connect(scan_, &QPushButton::clicked, this, [this] {
        if (!scanning()) return startScan();
        cancel_->store(true);
        status_->setText("Durduruluyor…");
    });
    connect(table_, &QTableWidget::itemSelectionChanged, this,
            [this] { ports_->setEnabled(table_->currentRow() >= 0 && !portWatcher_->isRunning()); });
    connect(ports_, &QPushButton::clicked, this, &DevicesPage::checkPorts);
    connect(portWatcher_, &QFutureWatcher<QStringList>::finished, this, [this] {
        QStringList p = portWatcher_->result();
        for (int r = 0; r < table_->rowCount(); ++r)
            if (table_->item(r, DevIp)->text() == portIp_)
            {
                table_->item(r, DevPorts)->setText(p.isEmpty() ? "Yaygın portlar kapalı" : p.join(", "));
                table_->item(r, DevPorts)->setToolTip(p.join("\n"));
            }
        ports_->setEnabled(true);
        ports_->setText("Açık portlara bak");
    });
}

DevicesPage::~DevicesPage()
{
    if (cancel_) cancel_->store(true);
    watcher_->waitForFinished();
    portWatcher_->waitForFinished();
}

bool DevicesPage::scanning() const { return watcher_->isRunning(); }

void DevicesPage::refreshInterfaces()
{
    if (scanning()) return;
    QString keep = iface_->currentData().toString();
    iface_->clear();
    interfaces_.clear();
    for (auto& n : listInterfaces())
    {
        if (!n.up || n.loopback || n.ipv4.empty()) continue;
        iface_->addItem(QString("%1  ·  %2/%3").arg(str(n.name), str(n.ipv4.toString())).arg(n.prefix), str(n.id));
        interfaces_.push_back(n);
    }
    int i = iface_->findData(keep);
    if (i >= 0) iface_->setCurrentIndex(i);
    scan_->setEnabled(!interfaces_.empty());
}

QString DevicesPage::deviceKind(const LanDevice& d) const
{
    if (d.isSelf) return "Bu bilgisayar";
    if (d.isGateway) return "Ağ geçidi (modem)";
    if (d.addresses > 4) return QString("%1 adrese yanıt veriyor").arg(d.addresses);
    if (!firstScan_ && !known_.contains(str(macToString(d.mac)))) return "Yeni cihaz";
    return "";
}

void DevicesPage::startScan()
{
    if (scanning() || iface_->currentIndex() < 0) return;
    const NetInterface itf = interfaces_[static_cast<size_t>(iface_->currentIndex())];
    known_ = settings_.value("devices/known").toStringList();
    firstScan_ = known_.isEmpty();
    table_->setSortingEnabled(false);
    table_->setRowCount(0);
    devices_.clear();
    cancel_ = std::make_shared<std::atomic<bool>>(false);
    bar_->setRange(0, 0);
    bar_->show();
    scan_->setText("Durdur");
    iface_->setEnabled(false);
    status_->setText("Cihazlar aranıyor…");
    auto cancel = cancel_;
    auto out = scanned_ = std::make_shared<std::vector<LanDevice>>();
    watcher_->setFuture(QtConcurrent::run([this, itf, cancel, out]() -> QString {
        ScanProgress cb;
        cb.found = [this](const LanDevice& d) { QMetaObject::invokeMethod(this, [this, d] { addRow(d); }, Qt::QueuedConnection); };
        cb.progress = [this](int done, int total) {
            QMetaObject::invokeMethod(this, [this, done, total] {
                bar_->setRange(0, total);
                bar_->setValue(done);
            }, Qt::QueuedConnection);
        };
        return str(scanLan(itf, cb, cancel.get(), *out));
    }));
}

void DevicesPage::addRow(const LanDevice& d)
{
    devices_.push_back(d);
    int r = table_->rowCount();
    table_->insertRow(r);
    auto* ip = new NumItem(str(d.ip.toString()), ipKey(d.ip));
    ip->setTextAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    table_->setItem(r, DevIp, ip);
    table_->setItem(r, DevName, new QTableWidgetItem(d.hostname.empty() ? "-" : str(d.hostname)));
    auto* vendor = new QTableWidgetItem(!d.vendor.empty() ? str(d.vendor) : macIsRandomized(d.mac) ? "Gizli (rastgele MAC)" : "Bilinmiyor");
    if (macIsRandomized(d.mac)) vendor->setToolTip("Telefon ve tabletler gizlilik için rastgele MAC adresi kullanabilir.");
    table_->setItem(r, DevVendor, vendor);
    table_->setItem(r, DevMac, new QTableWidgetItem(str(macToString(d.mac))));
    auto* kind = new QTableWidgetItem(deviceKind(d));
    if (kind->text() == "Yeni cihaz") kind->setForeground(Theme::current().severity(Severity::Medium));
    table_->setItem(r, DevKind, kind);
    table_->setItem(r, DevPorts, new QTableWidgetItem("-"));
    status_->setText(QString("%1 cihaz bulundu, arama sürüyor…").arg(devices_.size()));
}

void DevicesPage::onFinished()
{
    QString err = watcher_->result();
    bar_->hide();
    scan_->setText("Ağı tara");
    // Aynı MAC'li adresler birleştirilmiş son listeyi göster.
    table_->setRowCount(0);
    devices_.clear();
    for (const auto& d : *scanned_) addRow(d);
    iface_->setEnabled(true);
    table_->setSortingEnabled(true);
    table_->sortByColumn(DevIp, Qt::AscendingOrder);
    if (!err.isEmpty())
    {
        status_->setText(err);
        return;
    }
    int fresh = 0;
    for (const auto& d : devices_)
    {
        QString m = str(macToString(d.mac));
        if (!known_.contains(m))
        {
            known_ << m;
            if (!firstScan_ && !d.isSelf && !d.isGateway) ++fresh;
        }
    }
    settings_.setValue("devices/known", known_);
    status_->setText(QString("%1 cihaz bulundu%2. Son tarama: %3. Uyku modundaki telefonlar görünmeyebilir.")
                         .arg(devices_.size())
                         .arg(fresh ? QString(", %1 tanesi önceki taramalarda yoktu").arg(fresh) : QString())
                         .arg(QDateTime::currentDateTime().toString("HH:mm:ss")));
}

void DevicesPage::checkPorts()
{
    int r = table_->currentRow();
    if (r < 0 || portWatcher_->isRunning()) return;
    portIp_ = table_->item(r, DevIp)->text();
    ports_->setEnabled(false);
    ports_->setText("Deneniyor…");
    IpAddr ip;
    IpAddr::parse(portIp_.toStdString(), ip);
    portWatcher_->setFuture(QtConcurrent::run([ip]() -> QStringList {
        QStringList out;
        for (uint16_t p : checkCommonPorts(ip, nullptr)) out << QString("%1 %2").arg(p).arg(QString::fromUtf8(commonPortName(p)));
        return out;
    }));
}

#ifdef AGK_DEV_SCREENSHOTS
void DevicesPage::devCheckFirst()
{
    for (int r = 0; r < table_->rowCount(); ++r)
    {
        table_->selectRow(r);
        checkPorts();
        while (portWatcher_->isRunning()) QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        QCoreApplication::processEvents();
    }
    table_->selectRow(0);
}
#endif

// ===================================================================== Apps

AppsPage::AppsPage(QWidget* parent) : QWidget(parent)
{
    auto* l = pageLayout(this);
    search_ = new QLineEdit(this);
    search_->setPlaceholderText("Uygulama ara");
    search_->setClearButtonEnabled(true);
    l->addWidget(search_);
    auto* split = new QSplitter(Qt::Vertical, this);
    apps_ = makeSimpleTable({"Uygulama", "Etkin bağlantı", "Uzak adres", "Gönderilen", "Alınan"}, split);
    apps_->setFrameShape(QFrame::StyledPanel);
    apps_->horizontalHeader()->setStretchLastSection(false);
    apps_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    for (int c = 1; c < 5; ++c) apps_->setColumnWidth(c, 130);
    auto* bottom = new QWidget(split);
    auto* bl = new QVBoxLayout(bottom);
    bl->setContentsMargins(0, 4, 0, 0);
    title_ = new QLabel(bottom);
    title_->setObjectName("CardTitle");
    list_ = makeSimpleTable({"Karşı taraf", "IP adresi", "Port", "Servis", "Durum", "Veri"}, bottom);
    list_->setFrameShape(QFrame::StyledPanel);
    list_->horizontalHeader()->setStretchLastSection(false);
    list_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    list_->setColumnWidth(1, 230);
    list_->setColumnWidth(2, 70);
    list_->setColumnWidth(3, 120);
    list_->setColumnWidth(4, 100);
    list_->setColumnWidth(5, 100);
    bl->addWidget(title_);
    bl->addWidget(list_, 1);
    split->addWidget(apps_);
    split->addWidget(bottom);
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    l->addWidget(split, 1);
    note_ = mutedLabel("", this);
    note_->setWordWrap(true);
    l->addWidget(note_);

    timer_.setInterval(2000);
    connect(&timer_, &QTimer::timeout, this, &AppsPage::refresh);
    connect(search_, &QLineEdit::textChanged, this, &AppsPage::refresh);
    connect(apps_, &QTableWidget::itemSelectionChanged, this, [this] {
        if (apps_->signalsBlocked()) return;
        int r = apps_->currentRow();
        if (r >= 0) selected_ = apps_->item(r, 0)->text();
        showConnections();
    });
    connect(list_, &QTableWidget::cellDoubleClicked, this, [this](int r, int) {
        if (result_) emit filterPackets("ip " + list_->item(r, 1)->text());
    });
}

void AppsPage::setResult(ResultPtr r)
{
    result_ = std::move(r);
    if (timer_.isActive()) refresh();
}

void AppsPage::setActive(bool on)
{
    if (on)
    {
        refresh();
        timer_.start();
    }
    else
        timer_.stop();
}

void AppsPage::refresh()
{
    conns_ = listConnections();
    struct App
    {
        int active = 0;
        std::set<IpAddr> remotes;
        uint64_t sent = 0, received = 0;
    };
    std::map<std::string, App> m;
    for (const auto& c : conns_)
    {
        if (c.process.empty() || c.remote.empty() || c.remote.isLoopback()) continue;
        App& a = m[c.process];
        if (c.state == "Bağlı") ++a.active;
        a.remotes.insert(c.remote);
    }
    bool traffic = false;
    if (result_)
        for (const auto& c : result_->stats.conversations())
        {
            if (c.process.empty()) continue;
            traffic = true;
            App& a = m[c.process];
            const bool aLocal = c.a.isPrivate() || !c.b.isPrivate();
            a.remotes.insert(aLocal ? c.b : c.a);
            a.sent += aLocal ? c.aToB.bytes : c.bToA.bytes;
            a.received += aLocal ? c.bToA.bytes : c.aToB.bytes;
        }
    apps_->setColumnHidden(3, !traffic);
    apps_->setColumnHidden(4, !traffic);
    note_->setText(traffic ? "Gönderilen ve alınan miktarlar bu yakalama süresince ölçülmüştür."
                           : "Şu anki bağlantılar gösteriliyor. Uygulama başına veri miktarını ve alan adlarını görmek için canlı yakalamayı başlatın.");

    const int scroll = apps_->verticalScrollBar()->value();
    const int col = apps_->horizontalHeader()->sortIndicatorSection();
    const Qt::SortOrder order = apps_->horizontalHeader()->sortIndicatorOrder();
    const bool firstFill = apps_->rowCount() == 0;
    QSignalBlocker b(apps_);
    apps_->setSortingEnabled(false);
    apps_->setRowCount(0);
    const QString needle = search_->text().trimmed();
    for (const auto& kv : m)
    {
        QString name = str(kv.first);
        if (!needle.isEmpty() && !name.contains(needle, Qt::CaseInsensitive)) continue;
        int r = apps_->rowCount();
        apps_->insertRow(r);
        apps_->setItem(r, 0, new QTableWidgetItem(name));
        apps_->setItem(r, 1, new NumItem(QString::number(kv.second.active), kv.second.active));
        apps_->setItem(r, 2, new NumItem(QString::number(kv.second.remotes.size()), static_cast<double>(kv.second.remotes.size())));
        apps_->setItem(r, 3, new NumItem(str(formatBytes(kv.second.sent)), static_cast<double>(kv.second.sent)));
        apps_->setItem(r, 4, new NumItem(str(formatBytes(kv.second.received)), static_cast<double>(kv.second.received)));
    }
    apps_->setSortingEnabled(true);
    apps_->sortByColumn(firstFill ? (traffic ? 4 : 1) : col, firstFill ? Qt::DescendingOrder : order);
    int row = apps_->rowCount() ? 0 : -1;
    for (int r = 0; r < apps_->rowCount(); ++r)
        if (apps_->item(r, 0)->text() == selected_) row = r;
    if (row >= 0)
    {
        apps_->selectRow(row);
        selected_ = apps_->item(row, 0)->text();
    }
    apps_->verticalScrollBar()->setValue(scroll);
    showConnections();
}

void AppsPage::showConnections()
{
    struct Row
    {
        std::string state;
        uint64_t bytes = 0;
    };
    std::map<std::pair<IpAddr, uint16_t>, Row> rows;
    const std::string sel = selected_.toStdString();
    for (const auto& c : conns_)
        if (c.process == sel && !c.remote.empty() && !c.remote.isLoopback())
        {
            Row& r = rows[{c.remote, c.remotePort}];
            if (r.state != "Bağlı") r.state = c.state;
        }
    if (result_)
        for (const auto& c : result_->stats.conversations())
            if (c.process == sel)
            {
                const bool aLocal = c.a.isPrivate() || !c.b.isPrivate();
                Row& r = rows[aLocal ? std::make_pair(c.b, c.portB) : std::make_pair(c.a, c.portA)];
                r.bytes += c.bytes();
            }
    title_->setText(sel.empty() ? QString("Bağlantılar") : QString("%1 bağlantıları").arg(selected_));
    const int scroll = list_->verticalScrollBar()->value();
    const int col = list_->horizontalHeader()->sortIndicatorSection();
    const Qt::SortOrder order = list_->horizontalHeader()->sortIndicatorOrder();
    list_->setSortingEnabled(false);
    list_->setRowCount(static_cast<int>(rows.size()));
    int r = 0;
    for (const auto& kv : rows)
    {
        const std::string name = result_ ? result_->stats.nameOf(kv.first.first) : std::string();
        const QString ip = str(kv.first.first.toString());
        list_->setItem(r, 0, new QTableWidgetItem(!name.empty() ? str(name) : kv.first.first.isPrivate() ? "Yerel ağ" : ip));
        list_->setItem(r, 1, new QTableWidgetItem(ip));
        list_->setItem(r, 2, new NumItem(QString::number(kv.first.second), kv.first.second));
        list_->setItem(r, 3, new QTableWidgetItem(serviceName(kv.first.second)));
        list_->setItem(r, 4, new QTableWidgetItem(kv.second.state.empty() ? "Kapandı" : str(kv.second.state)));
        list_->setItem(r, 5, new NumItem(kv.second.bytes ? str(formatBytes(kv.second.bytes)) : "-", static_cast<double>(kv.second.bytes)));
        ++r;
    }
    list_->setSortingEnabled(true);
    list_->sortByColumn(col, order);
    list_->verticalScrollBar()->setValue(scroll);
}

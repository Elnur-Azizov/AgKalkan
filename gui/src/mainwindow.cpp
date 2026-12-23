#include "mainwindow.h"

#include <QAction>
#include <QApplication>
#include <QCloseEvent>
#include <QDesktopServices>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QProgressBar>
#include <QPushButton>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>

#include "agk/report.h"
#include "netpages.h"
#include "pages.h"
#include "theme.h"

using namespace agk;

namespace {

std::filesystem::path toPath(const QString& p)
{
#ifdef _WIN32
    return std::filesystem::path(p.toStdWString());
#else
    return std::filesystem::path(p.toStdString());
#endif
}

QString fromPath(const std::filesystem::path& p) { return QString::fromStdString(pathToUtf8(p)); }

bool isCaptureFile(const QString& path)
{
    QString s = QFileInfo(path).suffix().toLower();
    return s == "pcap" || s == "pcapng" || s == "cap" || s == "dmp";
}

struct PageInfo
{
    const char* nav;
    const char* title;
    const char* subtitle;
};
const PageInfo kPages[] = {
    {"Genel bakış", "Genel bakış", "Yakalamanın özeti, zaman çizelgesi ve öne çıkan uyarılar"},
    {"Uyarılar", "Uyarılar", "Kural tabanlı tespitler; her uyarı kanıt ve öneriyle birlikte"},
    {"Paketler", "Paketler", "Tüm paketler, katman ayrıntısı ve ham bayt görünümü"},
    {"Konuşmalar", "Konuşmalar", "Uç noktalar arasındaki akışlar (5'li demet)"},
    {"İstatistikler", "İstatistikler", "Adresler, servisler, alan adları ve protokoller"},
    {"Canlı yakalama", "Canlı yakalama", "Ağ trafiğini anlık olarak izleyin"},
    {"Uygulamalar", "Uygulamalar", "Hangi uygulama nereye bağlanıyor?"},
    {"Ağdaki cihazlar", "Ağdaki cihazlar", "Aynı ağa bağlı cihazlar ve üreticileri"},
};

} // namespace

MainWindow::MainWindow() : settings_("AgKalkan", "AgKalkan")
{
    dark_ = settings_.value("ui/dark", false).toBool();
    reveal_ = settings_.value("ui/revealSecrets", false).toBool();
    setWindowTitle("AgKalkan");
    setAcceptDrops(true);
    resize(1320, 840);
    setMinimumSize(1000, 640);

    watcher_ = new QFutureWatcher<ResultPtr>(this);
    connect(watcher_, &QFutureWatcher<ResultPtr>::finished, this, &MainWindow::onAnalysisFinished);

    buildUi();
    switchTo(PageOverview);
    overview_->setRecentFiles(settings_.value("recent").toStringList());
    liveTimer_.setInterval(250);
    connect(&liveTimer_, &QTimer::timeout, this, &MainWindow::liveTick);

    QByteArray geo = settings_.value("ui/geometry").toByteArray();
    if (!geo.isEmpty()) restoreGeometry(geo);
}

// ------------------------------------------------------------------- UI

void MainWindow::buildUi()
{
    auto* central = new QWidget(this);
    auto* h = new QHBoxLayout(central);
    h->setContentsMargins(0, 0, 0, 0);
    h->setSpacing(0);
    h->addWidget(buildSidebar());

    auto* right = new QWidget(central);
    right->setObjectName("Page");
    auto* v = new QVBoxLayout(right);
    v->setContentsMargins(0, 0, 0, 0);
    v->setSpacing(0);
    v->addWidget(buildHeader());

    pages_ = new QStackedWidget(right);
    overview_ = new OverviewPage(pages_);
    alerts_ = new AlertsPage(pages_);
    packets_ = new PacketsPage(pages_);
    conversations_ = new ConversationsPage(pages_);
    stats_ = new StatsPage(pages_);
    capture_ = new CapturePage(pages_);
    apps_ = new AppsPage(pages_);
    devices_ = new DevicesPage(pages_);
    for (QWidget* w : std::initializer_list<QWidget*>{overview_, alerts_, packets_, conversations_, stats_, capture_, apps_, devices_})
        pages_->addWidget(w);
    v->addWidget(pages_, 1);
    h->addWidget(right, 1);
    setCentralWidget(central);

    alerts_->setRevealSecrets(reveal_);

    // status bar
    statusLabel_ = new QLabel("Hazır", this);
    progress_ = new QProgressBar(this);
    progress_->setFixedWidth(180);
    progress_->setRange(0, 1000);
    progress_->setTextVisible(false);
    progress_->hide();
    cancelBtn_ = new QPushButton("İptal", this);
    cancelBtn_->hide();
    statusBar()->addWidget(statusLabel_, 1);
    statusBar()->addPermanentWidget(progress_);
    statusBar()->addPermanentWidget(cancelBtn_);
    statusBar()->setSizeGripEnabled(false);

    // wiring
    connect(cancelBtn_, &QPushButton::clicked, this, [this] {
        if (cancel_) cancel_->store(true);
        statusLabel_->setText("İptal ediliyor…");
    });
    connect(overview_, &OverviewPage::openFileRequested, this, &MainWindow::chooseFile);
    connect(overview_, &OverviewPage::openRecentRequested, this, &MainWindow::openFile);
    connect(overview_, &OverviewPage::captureRequested, this, &MainWindow::startLive);
    connect(apps_, &AppsPage::filterPackets, this, [this](const QString& f) {
        switchTo(PagePackets);
        packets_->setFilterText(f);
    });
    connect(overview_, &OverviewPage::showAllAlerts, this, [this] { switchTo(PageAlerts); });
    connect(overview_, &OverviewPage::alertActivated, this, [this](int idx) {
        switchTo(PageAlerts);
        alerts_->selectAlert(idx);
    });
    connect(alerts_, &AlertsPage::showPacket, this, [this](uint32_t n) {
        switchTo(PagePackets);
        packets_->goToPacket(n);
    });
    auto toPackets = [this](const QString& f) {
        switchTo(PagePackets);
        packets_->setFilterText(f);
    };
    connect(conversations_, &ConversationsPage::filterPackets, this, toPackets);
    connect(stats_, &StatsPage::filterPackets, this, toPackets);
    connect(capture_, &CapturePage::captureStarted, this, &MainWindow::beginLive);
    connect(capture_, &CapturePage::captureFinished, this, &MainWindow::endLive);
}

QWidget* MainWindow::buildSidebar()
{
    auto* side = new QWidget(this);
    side->setObjectName("Sidebar");
    side->setFixedWidth(212);
    auto* l = new QVBoxLayout(side);
    l->setContentsMargins(12, 18, 12, 14);
    l->setSpacing(2);

    auto* brand = new QLabel("AgKalkan", side);
    brand->setObjectName("Brand");
    auto* sub = new QLabel("Ağ trafiği analizi", side);
    sub->setObjectName("BrandSub");
    l->addWidget(brand);
    l->addWidget(sub);
    l->addSpacing(10);

    auto section = [&](const QString& t) {
        auto* s = new QLabel(t, side);
        s->setObjectName("SideSection");
        l->addWidget(s);
    };
    auto add = [&](int page) {
        auto* b = new QPushButton(QString::fromUtf8(kPages[page].nav), side);
        b->setObjectName("NavButton");
        b->setCheckable(true);
        b->setCursor(Qt::PointingHandCursor);
        connect(b, &QPushButton::toggled, this, [this, page](bool on) {
            if (on && current_ != page) switchTo(page);            // klavye ve ekran okuyucu da bunu kullanır
            else if (!on && current_ == page) nav_[page]->setChecked(true);
        });
        nav_[page] = b;
        l->addWidget(b);
    };
    section("CANLI");
    add(PageCapture);
    add(PageApps);
    add(PageDevices);
    section("ANALİZ");
    for (int p = PageOverview; p <= PageStats; ++p) add(p);
    l->addStretch();

    fileLabel_ = new QLabel(side);
    fileLabel_->setObjectName("Muted");
    fileLabel_->setWordWrap(true);
    l->addWidget(fileLabel_);
    auto* ver = new QLabel(QString("Sürüm %1").arg(AGK_VERSION), side);
    ver->setObjectName("Muted");
    l->addWidget(ver);
    return side;
}

QWidget* MainWindow::buildHeader()
{
    auto* hdr = new QWidget(this);
    hdr->setObjectName("Header");
    auto* l = new QHBoxLayout(hdr);
    l->setContentsMargins(24, 18, 24, 10);
    auto* titles = new QVBoxLayout();
    titles->setSpacing(2);
    title_ = new QLabel(hdr);
    title_->setObjectName("PageTitle");
    subtitle_ = new QLabel(hdr);
    subtitle_->setObjectName("PageSubtitle");
    titles->addWidget(title_);
    titles->addWidget(subtitle_);
    l->addLayout(titles, 1);

    openBtn_ = new QPushButton("Dosya aç…", hdr);
    openBtn_->setObjectName("Primary");
    openBtn_->setShortcut(QKeySequence::Open);
    openBtn_->setToolTip("pcap / pcapng dosyası aç (Ctrl+O)");
    stopLiveBtn_ = new QPushButton("Yakalamayı durdur", hdr);
    stopLiveBtn_->hide();
    connect(stopLiveBtn_, &QPushButton::clicked, this, [this] { capture_->stopCapture(); });
    reportBtn_ = new QPushButton("Rapor oluştur", hdr);
    reportBtn_->setEnabled(false);
    reportBtn_->setToolTip("HTML, CSV ve JSON raporlarını bir klasöre yaz");
    menuBtn_ = new QToolButton(hdr);
    menuBtn_->setText("⋯");
    menuBtn_->setPopupMode(QToolButton::InstantPopup);
    QFont mf = menuBtn_->font();
    mf.setPointSizeF(mf.pointSizeF() + 3);
    menuBtn_->setFont(mf);

    auto* menu = new QMenu(menuBtn_);
    QAction* darkAct = menu->addAction("Koyu tema");
    darkAct->setCheckable(true);
    darkAct->setChecked(dark_);
    connect(darkAct, &QAction::toggled, this, &MainWindow::setDark);
    QAction* revealAct = menu->addAction("Bulunan parolaları göster");
    revealAct->setCheckable(true);
    revealAct->setChecked(reveal_);
    connect(revealAct, &QAction::toggled, this, [this, revealAct](bool on) {
        if (on)
        {
            auto ans = QMessageBox::question(this, "Parolaları göster",
                                             "Açık metin parolalar arayüzde ve oluşturulan raporlarda maskelenmeden "
                                             "gösterilecek. Raporları paylaşırken dikkatli olun.\n\nDevam edilsin mi?");
            if (ans != QMessageBox::Yes)
            {
                QSignalBlocker b(revealAct);
                revealAct->setChecked(false);
                return;
            }
        }
        reveal_ = on;
        settings_.setValue("ui/revealSecrets", on);
        alerts_->setRevealSecrets(on);
    });
    menu->addSeparator();
    QAction* openReports = menu->addAction("Rapor klasörünü aç");
    connect(openReports, &QAction::triggered, this, [this] {
        QString dir = settings_.value("report/dir", QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation))
                                                        .filePath("AgKalkan/Raporlar")).toString();
        QDir().mkpath(dir);
        QDesktopServices::openUrl(QUrl::fromLocalFile(dir));
    });
    QAction* about = menu->addAction("Hakkında");
    connect(about, &QAction::triggered, this, &MainWindow::showAbout);
    menuBtn_->setMenu(menu);

    l->addWidget(stopLiveBtn_);
    l->addWidget(reportBtn_);
    l->addWidget(openBtn_);
    l->addWidget(menuBtn_);
    connect(openBtn_, &QPushButton::clicked, this, &MainWindow::chooseFile);
    connect(reportBtn_, &QPushButton::clicked, this, &MainWindow::exportReport);
    return hdr;
}

void MainWindow::switchTo(int page)
{
    current_ = page;
    pages_->setCurrentIndex(page);
    for (int i = 0; i < PageCount; ++i)
        if (nav_[i]) nav_[i]->setChecked(i == page);
    title_->setText(QString::fromUtf8(kPages[page].title));
    subtitle_->setText(QString::fromUtf8(kPages[page].subtitle));
    if (page == PageCapture) capture_->refreshInterfaces();
    if (page == PageDevices) devices_->refreshInterfaces();
    apps_->setActive(page == PageApps);
    if (live_) refreshCurrentPage();
}

void MainWindow::updateNavCounts()
{
    for (int i = 0; i < PageCount; ++i) nav_[i]->setText(QString::fromUtf8(kPages[i].nav));
    if (!result_) return;
    auto withCount = [](const char* name, size_t n) { return QString("%1   %2").arg(QString::fromUtf8(name)).arg(n); };
    nav_[PageAlerts]->setText(withCount(kPages[PageAlerts].nav, result_->alerts.size()));
    nav_[PagePackets]->setText(withCount(kPages[PagePackets].nav, static_cast<size_t>(result_->totalPackets)));
    nav_[PageConversations]->setText(withCount(kPages[PageConversations].nav, result_->stats.conversations().size()));
}

// ----------------------------------------------------------------- live

void MainWindow::startLive()
{
    switchTo(PageCapture);
    capture_->startCapture();
}

void MainWindow::beginLive(const QString& file, const NetInterface& itf)
{
    AnalysisOptions opt;
    opt.maxStoredPackets = 1000000;
    live_ = std::make_unique<LiveSession>(toPath(file), opt);
    localAddresses_ = itf.addresses;
    liveTicks_ = 0;
    liveAlerts_ = 0;
    pendingFile_ = file;
    setResult(live_->result());
    openBtn_->setEnabled(false);
    reportBtn_->setEnabled(false);
    stopLiveBtn_->show();
    statusLabel_->setText("Canlı yakalama başlatılıyor…");
    liveTimer_.start();
}

void MainWindow::liveTick()
{
    if (!live_) return;
    ++liveTicks_;
    live_->pump(80);
    // Kısa süren bağlantıların sahibini kaçırmamak için her seferinde bakılır.
    live_->attachProcesses(listConnections(), localAddresses_);
    if (current_ == PagePackets) packets_->refreshLive();
    if (liveTicks_ % 4 == 0) capture_->setRate(result_->stats);
    if (liveTicks_ % 8 == 0)
    {
        live_->updateAlerts();
        // Uyarı vektörü değişti: modeli görünür olmasa da tazele.
        alerts_->refreshLive();
        if (result_->alerts.size() > liveAlerts_ && current_ != PageAlerts)
            statusBar()->showMessage(QString("Yeni uyarı: %1").arg(QString::fromStdString(result_->alerts.front().title)), 6000);
        liveAlerts_ = result_->alerts.size();
        updateNavCounts();
        if (capture_->running())
            statusLabel_->setText(QString("Canlı yakalama sürüyor: %1 paket, %2 uyarı").arg(result_->totalPackets).arg(result_->alerts.size()));
        updateFileLabel();
        if (current_ != PageStats || liveTicks_ % 16 == 0) refreshCurrentPage();
    }
}

void MainWindow::refreshCurrentPage()
{
    switch (current_)
    {
    case PageOverview: overview_->setResult(result_); break;
    case PagePackets: packets_->refreshLive(); break;
    case PageConversations: conversations_->refreshLive(); break;
    case PageStats: stats_->refreshLive(result_); break;
    default: break;
    }
}

void MainWindow::endLive(bool ok)
{
    if (!live_) return;
    liveTimer_.stop();
    while (live_->pump(200) > 0) {}
    capture_->setRate(result_->stats, true);
    live_->attachProcesses(listConnections(), localAddresses_);
    live_->updateAlerts();
    live_.reset();
    stopLiveBtn_->hide();
    openBtn_->setEnabled(true);
    if (!ok && result_->totalPackets == 0)
    {
        setResult(nullptr);
        setWindowTitle("AgKalkan");
        fileLabel_->clear();
        statusLabel_->setText("Yakalama yapılamadı.");
        return;
    }
    const int page = current_;
    setResult(result_);
    reportBtn_->setEnabled(true);
    addRecent(pendingFile_);
    statusLabel_->setText(QString("Yakalama bitti: %1 paket, %2 uyarı").arg(result_->totalPackets).arg(result_->alerts.size()));
    if (page == PageCapture) switchTo(PageOverview);
}

// ------------------------------------------------------------- analysis

void MainWindow::chooseFile()
{
    QString dir = settings_.value("lastDir", QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation)).toString();
    QString f = QFileDialog::getOpenFileName(this, "Yakalama dosyası aç", dir,
                                             "Yakalama dosyaları (*.pcap *.pcapng *.cap);;Tüm dosyalar (*)");
    if (!f.isEmpty()) openFile(f);
}

void MainWindow::setBusy(bool busy, const QString& text)
{
    openBtn_->setEnabled(!busy);
    reportBtn_->setEnabled(!busy && result_ && result_->ok());
    progress_->setVisible(busy);
    cancelBtn_->setVisible(busy);
    if (!text.isEmpty()) statusLabel_->setText(text);
}

void MainWindow::openFile(const QString& path)
{
    if (watcher_->isRunning() || live_) return;
    if (!QFileInfo::exists(path))
    {
        QMessageBox::warning(this, "Dosya bulunamadı", path);
        return;
    }
    pendingFile_ = path;
    settings_.setValue("lastDir", QFileInfo(path).absolutePath());
    cancel_ = std::make_shared<std::atomic<bool>>(false);
    progress_->setValue(0);
    setBusy(true, QString("Analiz ediliyor: %1").arg(QFileInfo(path).fileName()));

    auto cancel = cancel_;
    auto fsPath = toPath(path);
    MainWindow* self = this;
    watcher_->setFuture(QtConcurrent::run([fsPath, cancel, self]() -> ResultPtr {
        AnalysisOptions opt;
        auto progress = [self](double frac, uint64_t n) {
            QMetaObject::invokeMethod(
                self,
                [self, frac, n] {
                    self->progress_->setValue(static_cast<int>(frac * 1000));
                    self->statusLabel_->setText(
                        QString("Analiz ediliyor… %1 paket (%%2)").arg(n).arg(static_cast<int>(frac * 100)));
                },
                Qt::QueuedConnection);
        };
        return std::make_shared<AnalysisResult>(analyzeFile(fsPath, opt, progress, cancel.get()));
    }));
}

void MainWindow::onAnalysisFinished()
{
    ResultPtr r = watcher_->result();
    if (!r || r->cancelled)
    {
        setBusy(false, "Analiz iptal edildi.");
        return;
    }
    if (!r->error.empty())
    {
        setBusy(false, "Analiz başarısız.");
        QMessageBox::critical(this, "Dosya açılamadı", QString::fromStdString(r->error));
        return;
    }
    addRecent(pendingFile_);
    setResult(r);
    setBusy(false, QString("%1 paket, %2 uyarı · %3 sn")
                       .arg(r->totalPackets)
                       .arg(r->alerts.size())
                       .arg(r->elapsedSec, 0, 'f', 2));
    switchTo(PageOverview);
}

void MainWindow::setResult(ResultPtr r)
{
    result_ = std::move(r);
    overview_->setResult(result_);
    alerts_->setResult(result_);
    packets_->setResult(result_);
    conversations_->setResult(result_);
    stats_->setResult(result_);
    apps_->setResult(result_);
    updateNavCounts();
    if (result_)
    {
        updateFileLabel();
        fileLabel_->setToolTip(fromPath(result_->file));
        setWindowTitle(live_ ? QString("Canlı yakalama — AgKalkan") : QString("%1 — AgKalkan").arg(fromPath(result_->file.filename())));
    }
}

void MainWindow::updateFileLabel()
{
    QString shown = fileLabel_->fontMetrics().elidedText(fromPath(result_->file.filename()), Qt::ElideMiddle, 184);
    fileLabel_->setText(QString("%1\n%2").arg(shown, QString::fromStdString(formatBytes(result_->fileSize))));
}

void MainWindow::addRecent(const QString& path)
{
    QStringList list = settings_.value("recent").toStringList();
    list.removeAll(path);
    list.prepend(path);
    while (list.size() > 8) list.removeLast();
    settings_.setValue("recent", list);
    overview_->setRecentFiles(list);
}

// --------------------------------------------------------------- report

void MainWindow::exportReport()
{
    if (!result_) return;
    QString def = settings_.value("report/dir", QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation))
                                                    .filePath("AgKalkan/Raporlar")).toString();
    QDir().mkpath(def);
    QString dir = QFileDialog::getExistingDirectory(this, "Raporların kaydedileceği klasör", def);
    if (dir.isEmpty()) return;
    settings_.setValue("report/dir", dir);

    QApplication::setOverrideCursor(Qt::WaitCursor);
    ReportOptions ro;
    ro.revealSecrets = reveal_;
    ReportFiles rf = writeReports(*result_, toPath(dir), ro);
    QApplication::restoreOverrideCursor();

    if (!rf.ok())
    {
        QMessageBox::critical(this, "Rapor oluşturulamadı", QString::fromStdString(rf.error));
        return;
    }
    QString folder = fromPath(rf.dir);
    statusLabel_->setText("Rapor yazıldı: " + folder);
    QMessageBox box(this);
    box.setWindowTitle("Rapor hazır");
    box.setText(QString("%1 dosya oluşturuldu.").arg(rf.files.size()));
    box.setInformativeText(folder);
    QPushButton* openHtml = box.addButton("Raporu aç", QMessageBox::AcceptRole);
    QPushButton* openDir = box.addButton("Klasörü aç", QMessageBox::ActionRole);
    box.addButton("Kapat", QMessageBox::RejectRole);
    box.exec();
    if (box.clickedButton() == openHtml)
        QDesktopServices::openUrl(QUrl::fromLocalFile(fromPath(rf.dir / "rapor.html")));
    else if (box.clickedButton() == openDir)
        QDesktopServices::openUrl(QUrl::fromLocalFile(folder));
}

// ---------------------------------------------------------------- misc

void MainWindow::setDark(bool dark)
{
    dark_ = dark;
    settings_.setValue("ui/dark", dark);
    Theme::apply(*qApp, dark);
    // re-render pages that bake colours into rich text
    if (result_)
    {
        overview_->setResult(result_);
        alerts_->setResult(result_);
    }
    for (QWidget* w : findChildren<QWidget*>()) w->update();
}

void MainWindow::showAbout()
{
    QMessageBox::about(this, "AgKalkan hakkında",
                       QString("<b>AgKalkan %1</b><br>Canlı ağ izleme, pcap / pcapng analizi ve kural tabanlı saldırı tespiti."
                               "<br><br>Çözümlenen protokoller: Ethernet, VLAN, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, "
                               "DHCP, HTTP, TLS (SNI), FTP, POP3, IMAP, SMTP, SSH, QUIC.<br><br>"
                               "Yalnızca izinli olduğunuz ağlarda kullanın.")
                           .arg(AGK_VERSION));
}

void MainWindow::dragEnterEvent(QDragEnterEvent* e)
{
    const auto urls = e->mimeData()->urls();
    if (!urls.isEmpty() && urls.first().isLocalFile() && isCaptureFile(urls.first().toLocalFile())) e->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* e)
{
    const auto urls = e->mimeData()->urls();
    if (!urls.isEmpty()) openFile(urls.first().toLocalFile());
}

void MainWindow::closeEvent(QCloseEvent* e)
{
    if (capture_->running())
    {
        auto ans = QMessageBox::question(this, "Yakalama sürüyor", "Canlı yakalama devam ediyor. Çıkılsın mı?");
        if (ans != QMessageBox::Yes)
        {
            e->ignore();
            return;
        }
    }
    if (watcher_->isRunning())
    {
        if (cancel_) cancel_->store(true);
        watcher_->waitForFinished();
    }
    settings_.setValue("ui/geometry", saveGeometry());
    e->accept();
}

#ifdef AGK_DEV_SCREENSHOTS
#include <QElapsedTimer>
#include <QEventLoop>
void MainWindow::devScreenshots(const QString& dir)
{
    auto wait = [](int ms) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < ms) QApplication::processEvents(QEventLoop::AllEvents, 20);
    };
    const char* names[] = {"overview", "alerts", "packets", "conversations", "stats", "capture", "apps", "devices"};
    if (qEnvironmentVariableIsSet("AGK_DEV_LIVE"))
    {
        resize(1320, 880);
        if (qEnvironmentVariableIsSet("AGK_DEV_FRAMES"))
        {
            int n = 0;
            auto film = [&](int ms) {
                for (int t = 0; t < ms; t += 250)
                {
                    wait(200);
                    grab().save(QString("%1/f_%2.png").arg(dir).arg(n++, 4, 10, QChar('0')));
                }
            };
            film(1500);
            startLive();
            film(9000);
            switchTo(PageApps);
            film(4500);
            switchTo(PageOverview);
            film(4000);
            switchTo(PageAlerts);
            film(4000);
            switchTo(PageDevices);
            film(700);
            devices_->startScan();
            film(5500);
            capture_->stopCapture();
            wait(1500);
            return;
        }
        startLive();
        wait(16000);
        for (int i : {int(PageCapture), int(PageApps), int(PageConversations), int(PageOverview), int(PageAlerts)})
        {
            switchTo(i);
            wait(2600);
            grab().save(QString("%1/live_%2.png").arg(dir, names[i]));
        }
        switchTo(PageDevices);
        devices_->startScan();
        wait(9000);
        devices_->devCheckFirst();
        wait(3000);
        grab().save(dir + "/live_devices.png");
        capture_->stopCapture();
        wait(2500);
        setDark(true);
        switchTo(PagePackets);
        packets_->setFilterText("http");
        packets_->goToPacket(1);
        wait(600);
        grab().save(dir + "/live_packets_dark.png");
        return;
    }
    while (watcher_->isRunning()) QApplication::processEvents(QEventLoop::AllEvents, 50);
    resize(1320, 880);
    wait(100);
    for (int pass = 0; pass < 2; ++pass)
    {
        if (pass == 1) setDark(true);
        for (int i = 0; i < PageCount; ++i)
        {
            switchTo(i);
            if (i == PagePackets && result_ && !result_->packets.empty()) packets_->goToPacket(2);
            wait(150);
            grab().save(QString("%1/%2%3.png").arg(dir, names[i], pass ? "_dark" : ""));
        }
    }
    setDark(false);
}
#endif

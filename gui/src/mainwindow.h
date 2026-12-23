#pragma once

#include <QFutureWatcher>
#include <QMainWindow>
#include <QSettings>
#include <QTimer>
#include <atomic>
#include <memory>

#include "models.h"

class QLabel;
class QPushButton;
class QToolButton;
class QStackedWidget;
class QProgressBar;
class OverviewPage;
class AlertsPage;
class PacketsPage;
class ConversationsPage;
class StatsPage;
class CapturePage;
class DevicesPage;
class AppsPage;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    MainWindow();
    void openFile(const QString& path);
    void startLive(); // --live
#ifdef AGK_DEV_SCREENSHOTS
    void devScreenshots(const QString& dir);
#endif

protected:
    void dragEnterEvent(QDragEnterEvent* e) override;
    void dropEvent(QDropEvent* e) override;
    void closeEvent(QCloseEvent* e) override;

private:
    enum Page
    {
        PageOverview,
        PageAlerts,
        PagePackets,
        PageConversations,
        PageStats,
        PageCapture,
        PageApps,
        PageDevices,
        PageCount
    };

    void buildUi();
    QWidget* buildSidebar();
    QWidget* buildHeader();
    void switchTo(int page);
    void setResult(ResultPtr r);
    void onAnalysisFinished();
    void chooseFile();
    void exportReport();
    void addRecent(const QString& path);
    void setDark(bool dark);
    void setBusy(bool busy, const QString& text = QString());
    void updateNavCounts();
    void showAbout();
    void beginLive(const QString& file, const agk::NetInterface& itf);
    void liveTick();
    void endLive(bool ok);
    void refreshCurrentPage();
    void updateFileLabel();

    QStackedWidget* pages_ = nullptr;
    QPushButton* nav_[PageCount] = {};
    QLabel* title_ = nullptr;
    QLabel* subtitle_ = nullptr;
    QLabel* fileLabel_ = nullptr;
    QPushButton* openBtn_ = nullptr;
    QPushButton* reportBtn_ = nullptr;
    QToolButton* menuBtn_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QProgressBar* progress_ = nullptr;
    QPushButton* cancelBtn_ = nullptr;

    OverviewPage* overview_ = nullptr;
    AlertsPage* alerts_ = nullptr;
    PacketsPage* packets_ = nullptr;
    ConversationsPage* conversations_ = nullptr;
    StatsPage* stats_ = nullptr;
    CapturePage* capture_ = nullptr;
    DevicesPage* devices_ = nullptr;
    AppsPage* apps_ = nullptr;
    QPushButton* stopLiveBtn_ = nullptr;

    std::unique_ptr<agk::LiveSession> live_;
    std::vector<agk::IpAddr> localAddresses_;
    QTimer liveTimer_;
    int liveTicks_ = 0;
    size_t liveConversations_ = 0;
    size_t liveAlerts_ = 0;

    ResultPtr result_;
    QFutureWatcher<ResultPtr>* watcher_ = nullptr;
    std::shared_ptr<std::atomic<bool>> cancel_;
    QString pendingFile_;
    QSettings settings_;
    bool dark_ = false;
    bool reveal_ = false;
    int current_ = PageOverview;
};

#pragma once

#include <QWidget>

#include "livecapture.h"
#include "models.h"

class QLabel;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QPushButton;
class QStackedWidget;
class QTableView;
class QTableWidget;
class QTextBrowser;
class QTreeWidget;
class QTreeWidgetItem;
class QVBoxLayout;
class QGridLayout;
class QProgressBar;
class MetricTile;
class TimelineChart;
class BarList;
class HexView;
class Card;

// ------------------------------------------------------------------------
class OverviewPage : public QWidget
{
    Q_OBJECT
public:
    explicit OverviewPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void setRecentFiles(const QStringList& files);

signals:
    void openFileRequested();
    void openRecentRequested(const QString& path);
    void captureRequested();
    void alertActivated(int alertIndex);
    void showAllAlerts();

private:
    QStackedWidget* stack_;
    QVBoxLayout* recentLayout_;
    QWidget* recentBox_;
    MetricTile* tPackets_;
    MetricTile* tBytes_;
    MetricTile* tDuration_;
    MetricTile* tAlerts_;
    TimelineChart* timeline_;
    BarList* protocols_;
    QWidget* severityRow_;
    QVBoxLayout* topAlerts_;
    QLabel* notes_;
    Card* notesCard_;
    ResultPtr result_;
};

// ------------------------------------------------------------------------
class AlertsPage : public QWidget
{
    Q_OBJECT
public:
    explicit AlertsPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void refreshLive();
    void selectAlert(int alertIndex);
    void setRevealSecrets(bool on) { reveal_ = on; showCurrent(); }

signals:
    void showPacket(uint32_t number);

private:
    void applyFilter();
    void showCurrent();

    AlertModel* model_;
    QTableView* view_;
    QComboBox* severity_;
    QLineEdit* search_;
    QTextBrowser* detail_;
    QPushButton* gotoPacket_;
    QStackedWidget* stack_;
    ResultPtr result_;
    std::string currentKey_;
    bool refreshing_ = false;
    bool reveal_ = false;
};

// ------------------------------------------------------------------------
class PacketsPage : public QWidget
{
    Q_OBJECT
public:
    explicit PacketsPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void refreshLive();
    void goToPacket(uint32_t number);
    void setFilterText(const QString& text);

private:
    void applyFilter();
    void showPacket(const agk::Packet* p);

    PacketModel* model_;
    QTableView* view_;
    QLineEdit* filter_;
    QLabel* count_;
    QLabel* filterError_;
    QTreeWidget* tree_;
    HexView* hex_;
    ResultPtr result_;
};

// ------------------------------------------------------------------------
class ConversationsPage : public QWidget
{
    Q_OBJECT
public:
    explicit ConversationsPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void refreshLive();

signals:
    void filterPackets(const QString& filter);

private:
    ConversationModel* model_;
    QTableView* view_;
    QLineEdit* search_;
    QLabel* count_;
};

// ------------------------------------------------------------------------
class StatsPage : public QWidget
{
    Q_OBJECT
public:
    explicit StatsPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void refreshLive(ResultPtr r);

signals:
    void filterPackets(const QString& filter);

private:
    QTableWidget* hosts_;
    QTableWidget* ports_;
    QTableWidget* domains_;
    QTableWidget* protocols_;
};

// ------------------------------------------------------------------------
class CapturePage : public QWidget
{
    Q_OBJECT
public:
    explicit CapturePage(QWidget* parent = nullptr);
    bool running() const;
    void refreshInterfaces();
    void startCapture();
    void stopCapture();
    agk::NetInterface currentInterface() const;
    void setRate(const agk::Stats& stats, bool complete = false); // saniye başına veri grafiği

signals:
    void captureStarted(const QString& file, const agk::NetInterface& itf);
    void captureFinished(bool ok);

private:
    void setRunning(bool on);
    void updateEngineNote();

    LiveCapture* cap_;
    std::vector<agk::NetInterface> interfaces_;
    QComboBox* iface_;
    QSpinBox* duration_;
    QComboBox* method_ = nullptr; // yalnızca Npcap kuruluysa gösterilir
    QPushButton* start_;
    QPushButton* stop_;
    QLabel* engine_;
    QLabel* status_;
    QLabel* elapsed_;
    QLabel* packets_;
    QLabel* size_;
    QProgressBar* bar_;
    TimelineChart* chart_;
    int durationSet_ = 0;
};

QTableView* makeTable(QWidget* parent);

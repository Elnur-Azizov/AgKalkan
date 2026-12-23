#pragma once

#include <QFutureWatcher>
#include <QSettings>
#include <QTimer>
#include <QWidget>
#include <atomic>
#include <memory>

#include "agk/netinfo.h"
#include "models.h"

class QLabel;
class QLineEdit;
class QComboBox;
class QProgressBar;
class QPushButton;
class QTableWidget;
class MetricTile;

// Yerel ağdaki cihazlar (ARP taraması).
class DevicesPage : public QWidget
{
    Q_OBJECT
public:
    explicit DevicesPage(QWidget* parent = nullptr);
    ~DevicesPage() override;
    void refreshInterfaces();
    void startScan();
    bool scanning() const;
#ifdef AGK_DEV_SCREENSHOTS
    void devCheckFirst();
#endif

private:
    void addRow(const agk::LanDevice& d);
    void onFinished();
    void checkPorts();
    QString deviceKind(const agk::LanDevice& d) const;

    std::vector<agk::NetInterface> interfaces_;
    std::vector<agk::LanDevice> devices_;
    QComboBox* iface_;
    QPushButton* scan_;
    QPushButton* ports_;
    QProgressBar* bar_;
    QLabel* status_;
    QTableWidget* table_;
    QFutureWatcher<QString>* watcher_;
    std::shared_ptr<std::vector<agk::LanDevice>> scanned_;
    QFutureWatcher<QStringList>* portWatcher_;
    QString portIp_;
    std::shared_ptr<std::atomic<bool>> cancel_;
    QSettings settings_;
    QStringList known_;
    bool firstScan_ = false;
};

// Hangi uygulama nereye bağlanıyor?
class AppsPage : public QWidget
{
    Q_OBJECT
public:
    explicit AppsPage(QWidget* parent = nullptr);
    void setResult(ResultPtr r);
    void refresh();
    void setActive(bool on);

signals:
    void filterPackets(const QString& filter);

private:
    void showConnections();

    ResultPtr result_;
    std::vector<agk::AppConnection> conns_;
    QTableWidget* apps_;
    QTableWidget* list_;
    QLineEdit* search_;
    QLabel* note_;
    QLabel* title_;
    QTimer timer_;
    QString selected_;
};

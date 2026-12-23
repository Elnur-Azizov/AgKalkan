#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QString>
#include <QTimer>

#include "agk/netinfo.h"

class QProcess;

// Yakalamayı ayrı bir süreçte (agkalkan-cli capture) çalıştırır. Yönetici izni
// yalnızca bu küçük sürece verilir; arayüz normal kullanıcı olarak kalır.
class LiveCapture : public QObject
{
    Q_OBJECT
public:
    struct Status
    {
        bool running = false;
        QString engine;
        qint64 elapsedMs = 0;
        qint64 packets = 0;
        qint64 bytes = 0;
        qint64 dropped = 0;
    };

    explicit LiveCapture(QObject* parent = nullptr);
    ~LiveCapture() override;

    QString start(const agk::NetInterface& itf, int durationSec, const QString& engine = "auto"); // hata metni ya da boş
    void stop();
    bool running() const { return active_; }
    QString outputFile() const { return outFile_; }
    static QString outputDir();

signals:
    void progress(const LiveCapture::Status& status);
    void finished(bool ok, const QString& message);

private:
    QString launch(bool elevated);
    bool processRunning(int& exitCode);
    void poll();
    void done(bool ok, const QString& message);

    agk::NetInterface itf_;
    int duration_ = 0;
    QString engine_ = "auto";
    bool active_ = false;
    bool elevated_ = false;
    bool stopping_ = false;
    QString outFile_, stopFile_, statusFile_;
    QTimer timer_;
    QElapsedTimer clock_;
    bool clockStarted_ = false;
#ifdef Q_OS_WIN
    void* process_ = nullptr;
#else
    QProcess* process_ = nullptr;
#endif
};

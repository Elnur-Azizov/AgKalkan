#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QTimer>
#include <QVector>

struct CaptureInterface
{
    int index = 0;
    QString name;        // \Device\NPF_{...} or eth0
    QString description; // "Wi-Fi", "Ethernet" ...
    QString label() const { return description.isEmpty() ? name : description; }
};

// Asynchronous wrapper around Wireshark's dumpcap.exe.
class DumpcapCapture : public QObject
{
    Q_OBJECT
public:
    explicit DumpcapCapture(QObject* parent = nullptr);

    static QString locate(const QString& configured);
    static QString defaultOutputDir();

    void setExecutable(const QString& path) { exe_ = path; }
    QString executable() const { return exe_; }

    void requestInterfaces();
    bool start(int interfaceIndex, int durationSec, const QString& captureFilter);
    void stop();
    bool running() const { return proc_ && proc_->state() != QProcess::NotRunning; }
    QString outputFile() const { return outFile_; }

signals:
    void interfacesReady(const QVector<CaptureInterface>& list, const QString& error);
    void progress(int elapsedSec, qint64 packets, qint64 fileBytes);
    void finished(const QString& file, bool ok, const QString& message);

private:
    void onStderr();
    void onFinished(int code, QProcess::ExitStatus status);

    QString exe_;
    QProcess* proc_ = nullptr;
    QProcess* listProc_ = nullptr;
    QTimer tick_;
    QElapsedTimer clock_;
    QString outFile_;
    QString stderrTail_;
    qint64 packets_ = 0;
    bool stopRequested_ = false;
};

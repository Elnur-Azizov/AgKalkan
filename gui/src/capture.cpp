#include "capture.h"

#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStandardPaths>

DumpcapCapture::DumpcapCapture(QObject* parent) : QObject(parent)
{
    tick_.setInterval(500);
    connect(&tick_, &QTimer::timeout, this, [this] {
        qint64 size = QFileInfo(outFile_).exists() ? QFileInfo(outFile_).size() : 0;
        emit progress(static_cast<int>(clock_.elapsed() / 1000), packets_, size);
    });
}

QString DumpcapCapture::locate(const QString& configured)
{
    if (!configured.isEmpty() && QFileInfo(configured).isExecutable()) return configured;
#ifdef Q_OS_WIN
    const QStringList candidates = {"C:/Program Files/Wireshark/dumpcap.exe", "C:/Program Files (x86)/Wireshark/dumpcap.exe"};
    for (const auto& c : candidates)
        if (QFileInfo::exists(c)) return c;
#endif
    QString inPath = QStandardPaths::findExecutable("dumpcap");
    return inPath;
}

QString DumpcapCapture::defaultOutputDir()
{
    QString docs = QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation);
    QString dir = QDir(docs).filePath("AgKalkan/Yakalamalar");
    QDir().mkpath(dir);
    return dir;
}

void DumpcapCapture::requestInterfaces()
{
    if (exe_.isEmpty())
    {
        emit interfacesReady({}, "dumpcap bulunamadı. Wireshark'ı (Npcap ile) kurun veya yolunu ayarlardan seçin.");
        return;
    }
    if (listProc_) return;
    listProc_ = new QProcess(this);
    connect(listProc_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus) {
        QVector<CaptureInterface> list;
        const QString out = QString::fromLocal8Bit(listProc_->readAllStandardOutput());
        const QString err = QString::fromLocal8Bit(listProc_->readAllStandardError()).trimmed();
        // Lines look like: "1. \Device\NPF_{GUID} (Wi-Fi)" or "1. eth0"
        static const QRegularExpression re(R"(^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$)");
        for (const QString& line : out.split('\n'))
        {
            auto m = re.match(line.trimmed());
            if (!m.hasMatch()) continue;
            CaptureInterface itf;
            itf.index = m.captured(1).toInt();
            itf.name = m.captured(2);
            itf.description = m.captured(3);
            list.push_back(itf);
        }
        QString error;
        if (list.isEmpty())
            error = code == 0 ? "Yakalanabilir arayüz bulunamadı. Npcap kurulu mu?" : (err.isEmpty() ? "dumpcap çalıştırılamadı." : err);
        listProc_->deleteLater();
        listProc_ = nullptr;
        emit interfacesReady(list, error);
    });
    connect(listProc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError e) {
        if (e != QProcess::FailedToStart || !listProc_) return;
        listProc_->deleteLater();
        listProc_ = nullptr;
        emit interfacesReady({}, "dumpcap başlatılamadı: " + exe_);
    });
    listProc_->start(exe_, {"-D"});
}

bool DumpcapCapture::start(int interfaceIndex, int durationSec, const QString& captureFilter)
{
    if (running() || exe_.isEmpty()) return false;
    QString stamp = QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss");
    outFile_ = QDir(defaultOutputDir()).filePath("yakalama_" + stamp + ".pcapng");
    packets_ = 0;
    stderrTail_.clear();
    stopRequested_ = false;

    QStringList args{"-i", QString::number(interfaceIndex), "-w", outFile_};
    if (durationSec > 0) args << "-a" << QString("duration:%1").arg(durationSec);
    if (!captureFilter.trimmed().isEmpty()) args << "-f" << captureFilter.trimmed();

    proc_ = new QProcess(this);
    connect(proc_, &QProcess::readyReadStandardError, this, &DumpcapCapture::onStderr);
    connect(proc_, &QProcess::finished, this, &DumpcapCapture::onFinished);
    connect(proc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError e) {
        if (e == QProcess::FailedToStart)
        {
            tick_.stop();
            emit finished(outFile_, false, "dumpcap başlatılamadı.");
            proc_->deleteLater();
            proc_ = nullptr;
        }
    });
    proc_->start(exe_, args);
    clock_.start();
    tick_.start();
    return true;
}

void DumpcapCapture::stop()
{
    if (!running()) return;
    stopRequested_ = true;
    proc_->terminate();
    QTimer::singleShot(1500, this, [this] {
        if (running()) proc_->kill(); // console apps ignore WM_CLOSE on Windows
    });
}

void DumpcapCapture::onStderr()
{
    QString chunk = QString::fromLocal8Bit(proc_->readAllStandardError());
    stderrTail_ += chunk;
    if (stderrTail_.size() > 4000) stderrTail_ = stderrTail_.right(4000);
    static const QRegularExpression re(R"(Packets(?: captured)?:\s*(\d+))");
    auto it = re.globalMatch(chunk);
    while (it.hasNext()) packets_ = it.next().captured(1).toLongLong();
}

void DumpcapCapture::onFinished(int code, QProcess::ExitStatus status)
{
    tick_.stop();
    bool fileOk = QFileInfo(outFile_).exists() && QFileInfo(outFile_).size() > 0;
    bool ok = fileOk && (code == 0 || stopRequested_ || status == QProcess::CrashExit);
    QString msg;
    if (!fileOk)
    {
        QString tail = stderrTail_.trimmed();
        msg = tail.isEmpty() ? "Yakalama dosyası oluşmadı." : tail.split('\n').last();
    }
    emit progress(static_cast<int>(clock_.elapsed() / 1000), packets_,
                  fileOk ? QFileInfo(outFile_).size() : 0);
    proc_->deleteLater();
    proc_ = nullptr;
    emit finished(outFile_, ok, msg);
}

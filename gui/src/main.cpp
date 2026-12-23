#include <QApplication>
#include <algorithm>
#include <QFont>
#include <QFontDatabase>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QSettings>

#include "agk/netinfo.h"
#include "mainwindow.h"
#include "theme.h"

namespace {

// Simple geometric app icon: rounded square with a shield outline.
QIcon makeAppIcon()
{
    QIcon icon;
    for (int size : {16, 24, 32, 48, 64, 128, 256})
    {
        QPixmap pm(size, size);
        pm.fill(Qt::transparent);
        QPainter p(&pm);
        p.setRenderHint(QPainter::Antialiasing);
        const double s = size;
        p.setPen(Qt::NoPen);
        p.setBrush(QColor("#2563eb"));
        p.drawRoundedRect(QRectF(0, 0, s, s), s * 0.22, s * 0.22);
        QPainterPath shield;
        shield.moveTo(s * 0.50, s * 0.18);
        shield.lineTo(s * 0.76, s * 0.28);
        shield.lineTo(s * 0.76, s * 0.50);
        shield.cubicTo(s * 0.76, s * 0.68, s * 0.64, s * 0.78, s * 0.50, s * 0.84);
        shield.cubicTo(s * 0.36, s * 0.78, s * 0.24, s * 0.68, s * 0.24, s * 0.50);
        shield.lineTo(s * 0.24, s * 0.28);
        shield.closeSubpath();
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(Qt::white, std::max(1.5, s * 0.07), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        p.drawPath(shield);
        p.setPen(QPen(Qt::white, std::max(1.2, s * 0.06), Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        p.drawLine(QPointF(s * 0.38, s * 0.52), QPointF(s * 0.62, s * 0.52));
        p.end();
        icon.addPixmap(pm);
    }
    return icon;
}

} // namespace

int main(int argc, char* argv[])
{
    QApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough);
    QApplication app(argc, argv);
    QApplication::setOrganizationName("AgKalkan");
    QApplication::setApplicationName("AgKalkan");
    QApplication::setApplicationVersion(AGK_VERSION);
    app.setWindowIcon(makeAppIcon());

    QFont f = app.font();
#ifdef Q_OS_WIN
    f.setFamilies({"Segoe UI Variable Text", "Segoe UI"});
    f.setPointSizeF(9.5);
#else
    if (QFontDatabase::families().contains("Inter")) f.setFamily("Inter");
    f.setPointSizeF(10);
#endif
    app.setFont(f);

    {
        const QString oui = QApplication::applicationDirPath() + "/oui.txt";
#ifdef Q_OS_WIN
        agk::OuiDb::instance().load(oui.toStdWString());
#else
        agk::OuiDb::instance().load(oui.toStdString());
#endif
    }

    QSettings settings("AgKalkan", "AgKalkan");
    Theme::apply(app, settings.value("ui/dark", false).toBool());

    MainWindow w;
    w.show();
    const QStringList args = QApplication::arguments();
    if (args.contains("--live")) w.startLive();
    else if (args.size() > 1 && !args.at(1).startsWith('-')) w.openFile(args.at(1));
#ifdef AGK_DEV_SCREENSHOTS
    if (qEnvironmentVariableIsSet("AGK_SHOT_DIR"))
    {
        w.devScreenshots(qEnvironmentVariable("AGK_SHOT_DIR"));
        return 0;
    }
#endif
    return app.exec();
}

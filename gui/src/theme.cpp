#include "theme.h"

#include <QApplication>
#include <QFont>
#include <QFontDatabase>
#include <QPalette>
#include <QStyleFactory>

namespace {
Theme g_current = Theme::light();
}

Theme Theme::light()
{
    Theme t;
    t.dark = false;
    t.window = QColor("#f5f6f8");
    t.surface = QColor("#ffffff");
    t.surfaceAlt = QColor("#f9fafb");
    t.border = QColor("#e3e6ea");
    t.text = QColor("#1d2433");
    t.muted = QColor("#6b7280");
    t.accent = QColor("#2563eb");
    t.accentText = QColor("#ffffff");
    t.selection = QColor("#e8efff");
    t.hover = QColor("#f1f3f6");
    return t;
}

Theme Theme::darkTheme()
{
    Theme t;
    t.dark = true;
    t.window = QColor("#111318");
    t.surface = QColor("#181b21");
    t.surfaceAlt = QColor("#1d2027");
    t.border = QColor("#2a2e37");
    t.text = QColor("#e4e6eb");
    t.muted = QColor("#9096a3");
    t.accent = QColor("#5b8def");
    t.accentText = QColor("#ffffff");
    t.selection = QColor("#22324f");
    t.hover = QColor("#20242c");
    return t;
}

const Theme& Theme::current() { return g_current; }

QColor Theme::severity(agk::Severity s) const
{
    using agk::Severity;
    if (dark)
    {
        switch (s)
        {
        case Severity::Critical: return QColor("#f97066");
        case Severity::High: return QColor("#fb8a4f");
        case Severity::Medium: return QColor("#f0b44c");
        case Severity::Low: return QColor("#9aa4b2");
        case Severity::Info: return QColor("#7c8594");
        }
    }
    switch (s)
    {
    case Severity::Critical: return QColor("#b42318");
    case Severity::High: return QColor("#c4320a");
    case Severity::Medium: return QColor("#a15c07");
    case Severity::Low: return QColor("#475467");
    case Severity::Info: return QColor("#667085");
    }
    return text;
}

QColor Theme::severityBg(agk::Severity s) const
{
    QColor c = severity(s);
    c.setAlpha(dark ? 46 : 26);
    return c;
}

QString Theme::styleSheet() const
{
    auto c = [](const QColor& col) { return col.name(QColor::HexArgb); };
    QString s = R"(
* { outline: 0; }
QMainWindow, QWidget#Page { background: %WINDOW%; }
QWidget { color: %TEXT%; }
QToolTip { background: %SURFACE%; color: %TEXT%; border: 1px solid %BORDER%; padding: 4px 6px; }

/* sidebar */
QWidget#Sidebar { background: %SURFACE%; border-right: 1px solid %BORDER%; }
QLabel#Brand { font-size: 15px; font-weight: 600; padding: 2px 0 0 4px; }
QLabel#BrandSub { color: %MUTED%; font-size: 11px; padding-left: 4px; }
QLabel#SideSection { color: %MUTED%; font-size: 11px; padding: 14px 8px 4px 10px; }
QPushButton#NavButton { text-align: left; padding: 7px 10px; border: 0; border-radius: 6px;
    background: transparent; color: %TEXT%; }
QPushButton#NavButton:hover { background: %HOVER%; }
QPushButton#NavButton:checked { background: %SELECTION%; color: %ACCENT%; font-weight: 600; }
QPushButton#NavButton:disabled { color: %MUTED%; }

/* header */
QWidget#Header { background: %WINDOW%; }
QLabel#PageTitle { font-size: 18px; font-weight: 600; }
QLabel#PageSubtitle { color: %MUTED%; }

/* cards */
QFrame#Card { background: %SURFACE%; border: 1px solid %BORDER%; border-radius: 8px; }
QLabel#CardTitle { font-weight: 600; }
QLabel#Muted { color: %MUTED%; }
QLabel#MetricValue { font-size: 22px; font-weight: 600; }
QLabel#MetricLabel { color: %MUTED%; font-size: 11px; }

/* buttons */
QPushButton { background: %SURFACE%; border: 1px solid %BORDER%; border-radius: 6px; padding: 6px 12px; }
QPushButton:hover { background: %HOVER%; }
QPushButton:pressed { background: %BORDER%; }
QPushButton:disabled { color: %MUTED%; }
QPushButton#Primary { background: %ACCENT%; color: %ACCENTTEXT%; border-color: %ACCENT%; font-weight: 600; }
QPushButton#Primary:hover { background: %ACCENTHOVER%; }
QPushButton#Primary:disabled { background: %BORDER%; border-color: %BORDER%; color: %MUTED%; }
QPushButton#Link { border: 0; background: transparent; color: %ACCENT%; padding: 2px 0; text-align: left; }
QPushButton#Link:hover { text-decoration: underline; }
QToolButton { background: transparent; border: 1px solid transparent; border-radius: 6px; padding: 4px 8px; }
QToolButton:hover { background: %HOVER%; border-color: %BORDER%; }
QToolButton::menu-indicator { image: none; width: 0; }

/* inputs */
QLineEdit, QComboBox, QSpinBox { background: %SURFACE%; border: 1px solid %BORDER%; border-radius: 6px;
    padding: 5px 8px; selection-background-color: %ACCENT%; selection-color: %ACCENTTEXT%; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: %ACCENT%; }
QLineEdit[invalid="true"] { border-color: #d92d20; }
QComboBox { padding-right: 26px; }
QComboBox::drop-down { border: 0; width: 26px; }
QComboBox::down-arrow { image: url(:/chevron.png); width: 12px; height: 12px; }
QComboBox QAbstractItemView { background: %SURFACE%; border: 1px solid %BORDER%; selection-background-color: %SELECTION%;
    selection-color: %TEXT%; }
QCheckBox { spacing: 6px; }

/* tables */
QTableView, QTreeView, QTreeWidget, QListWidget { background: %SURFACE%; border: 1px solid %BORDER%; border-radius: 8px;
    gridline-color: transparent; selection-background-color: %SELECTION%; selection-color: %TEXT%;
    alternate-background-color: %SURFACEALT%; }
QTableView::item, QTreeView::item { padding: 0 6px; border: 0; }
QTableView::item:hover, QTreeView::item:hover { background: %HOVER%; }
QTableView::item:selected, QTreeView::item:selected { background: %SELECTION%; color: %TEXT%; }
QHeaderView { background: transparent; }
QHeaderView::section { background: %SURFACE%; color: %MUTED%; border: 0; border-bottom: 1px solid %BORDER%;
    padding: 6px 8px; font-weight: 500; }
QTableCornerButton::section { background: %SURFACE%; border: 0; }

QPlainTextEdit, QTextBrowser { background: %SURFACE%; border: 1px solid %BORDER%; border-radius: 8px; padding: 6px; }

/* scrollbars */
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: %BORDER%; border-radius: 4px; min-height: 30px; }
QScrollBar::handle:vertical:hover { background: %MUTED%; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: %BORDER%; border-radius: 4px; min-width: 30px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }

QSplitter::handle { background: transparent; }
QSplitter::handle:horizontal { width: 8px; }
QSplitter::handle:vertical { height: 8px; }

QProgressBar { background: %BORDER%; border: 0; border-radius: 3px; height: 6px; max-height: 6px; }
QProgressBar::chunk { background: %ACCENT%; border-radius: 3px; }

QStatusBar { background: %SURFACE%; border-top: 1px solid %BORDER%; color: %MUTED%; }
QStatusBar::item { border: 0; }
QMenu { background: %SURFACE%; border: 1px solid %BORDER%; padding: 4px; }
QMenu::item { padding: 6px 18px 6px 12px; border-radius: 4px; }
QMenu::item:selected { background: %HOVER%; color: %TEXT%; }
QMenu::separator { height: 1px; background: %BORDER%; margin: 4px 6px; }
QMessageBox { background: %SURFACE%; }
)";
    QColor accentHover = dark ? accent.lighter(115) : accent.darker(112);
    s.replace("%WINDOW%", c(window));
    s.replace("%SURFACEALT%", c(surfaceAlt));
    s.replace("%SURFACE%", c(surface));
    s.replace("%BORDER%", c(border));
    s.replace("%TEXT%", c(text));
    s.replace("%MUTED%", c(muted));
    s.replace("%ACCENTTEXT%", c(accentText));
    s.replace("%ACCENTHOVER%", c(accentHover));
    s.replace("%ACCENT%", c(accent));
    s.replace("%SELECTION%", c(selection));
    s.replace("%HOVER%", c(hover));
    return s;
}

void Theme::apply(QApplication& app, bool dark)
{
    g_current = dark ? darkTheme() : light();
    const Theme& t = g_current;
    app.setStyle(QStyleFactory::create("Fusion"));

    QPalette p;
    p.setColor(QPalette::Window, t.window);
    p.setColor(QPalette::WindowText, t.text);
    p.setColor(QPalette::Base, t.surface);
    p.setColor(QPalette::AlternateBase, t.surfaceAlt);
    p.setColor(QPalette::Text, t.text);
    p.setColor(QPalette::Button, t.surface);
    p.setColor(QPalette::ButtonText, t.text);
    p.setColor(QPalette::Highlight, t.accent);
    p.setColor(QPalette::HighlightedText, t.accentText);
    p.setColor(QPalette::ToolTipBase, t.surface);
    p.setColor(QPalette::ToolTipText, t.text);
    p.setColor(QPalette::PlaceholderText, t.muted);
    p.setColor(QPalette::Mid, t.border);
    p.setColor(QPalette::Disabled, QPalette::Text, t.muted);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, t.muted);
    p.setColor(QPalette::Disabled, QPalette::WindowText, t.muted);
    app.setPalette(p);
    app.setStyleSheet(t.styleSheet());
}

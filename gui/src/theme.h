#pragma once

#include <QColor>
#include <QString>

#include "agk/types.h"

class QApplication;

// Central colour palette. Two variants (light / dark), deliberately muted:
// one accent colour, neutral greys and severity colours used only for small
// indicators.
struct Theme
{
    bool dark = false;
    QColor window, surface, surfaceAlt, border, text, muted, accent, accentText, selection, hover;

    static Theme light();
    static Theme darkTheme();
    static const Theme& current();
    static void apply(QApplication& app, bool dark);

    QColor severity(agk::Severity s) const;
    QColor severityBg(agk::Severity s) const;
    QString styleSheet() const;
};

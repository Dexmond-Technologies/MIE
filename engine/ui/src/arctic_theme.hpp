// Arctic Intelligence V1.0 theme, original Dexmond favicon loader, and technical iconography.
#pragma once

#include <QIcon>
#include <QImage>
#include <QPixmap>
#include <QString>

namespace mie::ui {

// Loads the original embedded Dexmond favicon (:/assets/favicon.jpeg) without alteration.
QImage load_original_dexmond_favicon();

// Loads the embedded Dexmond MIE Neon Cyan Cyber Core splash artwork (:/assets/mie_splash.png).
QImage load_splash_artwork();

// Returns a high-DPI scaled pixmap of the original Dexmond favicon.
QPixmap make_dexmond_logo_pixmap(int size);

// Multi-resolution application and tray icon built strictly from the original Dexmond favicon.
QIcon make_program_icon();

// Crisp minimal technical reticle icon for the compact file-inspection drop zone.
QPixmap make_drop_reticle_pixmap(int size);

// Crisp minimal technical inspection badge for the empty results state.
QPixmap make_idle_reticle_pixmap(int size);

// Application-wide Arctic Intelligence V1.0 Qt stylesheet.
QString arctic_stylesheet();

}  // namespace mie::ui

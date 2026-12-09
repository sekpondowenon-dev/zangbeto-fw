#include <QApplication>
#include <QLabel>
#include <QString>
#include "pare-feu/version.hpp"

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QLabel fenetre(QString("Zangbeto-FW v%1")
                       .arg(QString::fromStdString(zfw::version())));
    fenetre.resize(400, 200);
    fenetre.show();
    return app.exec();
}
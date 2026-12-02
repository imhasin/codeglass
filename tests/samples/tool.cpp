#include <iostream>
#include <fstream>
#include <string>
#include <cstdlib>

class Runner {
public:
    explicit Runner(std::string base) : base_(base) {}
    std::string read(const std::string &name) {
        std::ifstream in(base_ + "/" + name);
        std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        return s;
    }
    int run(const std::string &cmd) { return std::system(cmd.c_str()); }
private:
    std::string base_;
};

int main(int argc, char *argv[]) {
    Runner r("/var/data");
    std::string line;
    std::getline(std::cin, line);
    std::cout << r.read(line) << std::endl;
    return r.run("tar czf /tmp/b.tgz " + std::string(argv[1]));
}

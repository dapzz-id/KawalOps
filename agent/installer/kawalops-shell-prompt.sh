case $- in
    *i*) PS1="$(id -un)@$(hostname -s)"':${PWD}$ ' ;;
esac

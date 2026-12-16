/**
 * @name What actually got extracted
 * @kind table
 * @id urop/whatsin
 */
import cpp

predicate row(string k, string v) {
  exists(File f, int n |
    n = count(Function fn | fn.hasDefinition() and fn.getFile() = f) and
    n > 3 and
    k = "FILE " + f.getBaseName() and
    v = n.toString()
  )
  or
  k = "fn VIOSockSelect" and v = count(Function fn | fn.getName() = "VIOSockSelect").toString()
  or
  k = "fn VIOSockSelectCheckPkt" and
    v = count(Function fn | fn.getName() = "VIOSockSelectCheckPkt").toString()
  or
  k = "fn VIOSockSelectCopyFds" and
    v = count(Function fn | fn.getName() = "VIOSockSelectCopyFds").toString()
  or
  k = "field fd_count" and v = count(Field fl | fl.getName() = "fd_count").toString()
  or
  k = "struct VIRTIO_VSOCK_FD_SET" and
    v = count(Struct s | s.getName().matches("%VIRTIO_VSOCK_FD_SET%")).toString()
}

from string k, string v
where row(k, v)
select k, v

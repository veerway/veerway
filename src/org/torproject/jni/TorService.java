package org.torproject.jni;

import java.io.FileDescriptor;

/**
 * Minimal JNI wrapper over libtor.so - exactly the same class, method
 * and field names as in guardianproject/tor-android (tor-android-binary).
 * The names are mandatory: the JNI symbols in libtor.so are bound to the class
 * org.torproject.jni.TorService (Java_org_torproject_jni_TorService_*),
 * and the native code writes the configuration pointer into the torConfiguration field
 * and the control-port descriptor into torControlFd.
 *
 * The idea: tor works as a library inside the app process,
 * so Android does not require exec() of a binary from the app directory
 * (SELinux allows untrusted_app execute only on libs from the APK).
 */
public class TorService {

    // libtor.so ABI: the native code reads and writes these fields by name
    private long torConfiguration = -1;
    private int torControlFd = -1;

    /** the field value, so d8 does not drop it as unused */
    public long configurationPointer() { return torConfiguration; }
    public int controlFd() { return torControlFd; }

    public native boolean createTorConfiguration();
    public native void mainConfigurationFree();
    public native boolean mainConfigurationSetCommandLine(String[] args);
    public native boolean mainConfigurationSetupControlSocket();
    /** blocks the calling thread: this is the main tor loop */
    public native int runMain();
    public static native FileDescriptor prepareFileDescriptor(String path);
}

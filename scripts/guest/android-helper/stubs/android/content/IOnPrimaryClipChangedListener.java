package android.content;

// Compile-time stand-in for the framework's hidden AIDL interface; not
// put in the dex (the device's own class is used).
public interface IOnPrimaryClipChangedListener extends android.os.IInterface {
    void dispatchPrimaryClipChanged() throws android.os.RemoteException;

    abstract class Stub extends android.os.Binder implements IOnPrimaryClipChangedListener {
        public Stub() {
        }

        @Override
        public android.os.IBinder asBinder() {
            return this;
        }
    }
}
